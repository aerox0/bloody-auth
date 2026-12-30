import { spawn, type ChildProcess } from "node:child_process";
import { createSocket } from "node:dgram";
import { setServers as setDnsServers } from "node:dns";
import { createHash, createPrivateKey, createSign, hkdfSync, randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Pool } from "pg";
import {
  createBunRedisSecondaryStorage,
  type BunRedisSecondaryStorage,
} from "./redis.js";
import {
  CORE_TABLES,
  referenceAuthOptions,
  referenceProfile,
  validateReferenceProfile,
  type Profile,
  type ProfileDeliveryFixture,
  type ProfileTwoFactorConfig,
  type ProfileEmailOtpConfig,
  type ProfileMagicLinkConfig,
  type ProfileBearerConfig,
  type ProfileExpoConfig,
  type ProfileElectronConfig,
  type ProfileStripeConfig,
  type ProfileI18nConfig,
  type ProfileOpenApiConfig,
  type ProfileTestUtilsConfig,
  type ProfileOneTimeTokenConfig,
  type ProfileApiKeyConfig,
  type ProfileJwtConfig,
  type ProfilePasskeyConfig,
  type ProfileSiweConfig,
  type ProfileDeviceAuthorizationConfig,
  type ProfileOAuthProviderConfig,
  type ProfileMcpConfig,
  type ProfileCimdConfig,
  type ProfileSsoConfig,
  type ProfileScimConfig,
  type ProfileApiKeyConfiguration,
  type ProfilePhoneNumberConfig,
  type ProfileMultiSessionConfig,
  type ProfileLastLoginMethodConfig,
  type ProfileCustomSessionConfig,
  type ProfileOrganizationConfig,
  type ProfileAdminConfig,
  type ProfileAnonymousConfig,
  type ProfileUsernameConfig,
  resolvedUsernameNormalization,
  type ProfileHookFixture,
  type ReferenceProfile,
} from "./profile.js";
import {
  DeliveryFixtureError,
  deliverProfileMessage,
  runReferenceDelivery,
  runReferenceDeliveryTransaction,
} from "./delivery.js";
import { rewriteFixtureEnv } from "./fixture-origins.js";
import { currentResourceOwner } from "./ownership.js";
import {
  assertLoopbackPostgresUrl,
  delay,
  isRecord,
  normalizeDirectInput,
  parsePeerEffectEvent,
  redactError,
  redactionSecrets,
  redactSecrets,
  type PeerEffectEvent,
} from "./peer-common.js";
import { pin, validatePin } from "./reference.js";
import { siweRandomNonce, siweVerifyMessage } from "./siwe-wallet.js";
import { pinnedProviderEndpoints } from "./social-providers.js";

export type { PeerEffectEvent } from "./peer-common.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const READY_TIMEOUT_MS = 120_000;
const DIRECT_TIMEOUT_MS = 15_000;

export type PeerEffectListener = (event: PeerEffectEvent) => void;

export type Peer = {
  url: string;
  direct(operation: string, input: object): Promise<unknown>;
  onEffect(listener: PeerEffectListener): () => void;
  close(): Promise<void>;
};

export const livePeers = new Set<Peer>();

let cachedPinnedCloneRoot: Promise<string> | null = null;

async function pinnedCloneRoot(): Promise<string> {
  if (!cachedPinnedCloneRoot) {
    cachedPinnedCloneRoot = (async () => {
      const pinned = await pin("../../better-auth");
      validatePin(pinned);
      return resolve(COMPAT_ROOT, "../../better-auth");
    })().catch((error: unknown) => {
      cachedPinnedCloneRoot = null;
      throw error;
    });
  }
  return await cachedPinnedCloneRoot;
}

function databaseOption(
  pool: Pool,
  schema: string,
  cloneRequire: ReturnType<typeof createRequire>,
  casing?: "camel" | "snake",
): unknown {
  if (schema === "public" && casing === undefined) return pool;
  const { PostgresDialect } = cloneRequire("kysely") as {
    PostgresDialect: new (config: { pool: Pool }) => unknown;
  };
  return {
    dialect: new PostgresDialect({ pool }),
    type: "postgres",
    ...(schema !== "public" ? { schemaName: schema } : {}),
    ...(casing !== undefined ? { casing } : {}),
  };
}

type ReferenceTwoFactorFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceTwoFactorFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceTwoFactorFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/two-factor");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    twoFactor?: ReferenceTwoFactorFactory;
    default?: unknown;
  };
  const factory =
    loaded.twoFactor ??
    (isRecord(loaded.default) &&
    typeof loaded.default.twoFactor === "function"
      ? (loaded.default.twoFactor as ReferenceTwoFactorFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference two-factor plugin is unavailable");
  }
  return factory;
}

function referenceTwoFactorPluginOptions(
  config: ProfileTwoFactorConfig,
  profile?: ReferenceProfile,
  emitEffect?: (effect: Record<string, unknown>) => void,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.issuer !== undefined) options.issuer = config.issuer;
  if (config.twoFactorTable !== undefined) {
    options.twoFactorTable = config.twoFactorTable;
  }
  if (config.schema !== undefined) {
    options.schema = config.schema;
  }
  if (config.skipVerificationOnEnable !== undefined) {
    options.skipVerificationOnEnable = config.skipVerificationOnEnable;
  }
  if (config.allowPasswordless !== undefined) {
    options.allowPasswordless = config.allowPasswordless;
  }
  if (config.twoFactorCookieMaxAge !== undefined) {
    options.twoFactorCookieMaxAge = config.twoFactorCookieMaxAge;
  }
  if (config.trustDeviceMaxAge !== undefined) {
    options.trustDeviceMaxAge = config.trustDeviceMaxAge;
  }
  if (config.accountLockout !== undefined) {
    options.accountLockout = { ...config.accountLockout };
  }
  if (config.totp !== undefined) {
    const totp: Record<string, unknown> = {};
    if (config.totp.digits !== undefined) totp.digits = config.totp.digits;
    if (config.totp.period !== undefined) totp.period = config.totp.period;
    if (config.totp.disable !== undefined) totp.disable = config.totp.disable;
    if (config.totp.allowPasswordless !== undefined) {
      totp.allowPasswordless = config.totp.allowPasswordless;
    }
    options.totpOptions = totp;
  }
  if (config.otp !== undefined) {
    const otp: Record<string, unknown> = {};
    if (config.otp.period !== undefined) otp.period = config.otp.period;
    if (config.otp.digits !== undefined) otp.digits = config.otp.digits;
    if (config.otp.allowedAttempts !== undefined) {
      otp.allowedAttempts = config.otp.allowedAttempts;
    }
    if (config.otp.storeOTP !== undefined) {
      otp.storeOTP = config.otp.storeOTP;
    }
    const send = config.otp.sendOTP;
    if (send !== undefined && profile !== undefined && emitEffect !== undefined) {
      otp.sendOTP = async (data: unknown): Promise<void> => {
        const payload = isRecord(data) ? data : {};
        const user = isRecord(payload.user) ? payload.user : {};
        const otpValue = typeof payload.otp === "string" ? payload.otp : "";
        const target = typeof user.email === "string" ? user.email : "";
        const name = typeof user.name === "string" ? user.name : "";
        if (profile.delivery !== undefined) {
          await deliverProfileMessage(
            profile,
            {
              channel: send.channel,
              recipient: target,
              template: send.template,
              variables: { name, email: target, otp: otpValue },
            },
            process.env,
          );
        }
        if (send.effect !== undefined) {
          emitEffect({
            kind: "effect",
            effect: {
              kind: "delivery",
              name: send.effect,
              channel: send.channel,
              target,
              url: "",
              data: { template: send.template },
            },
          });
        }
      };
    }
    options.otpOptions = otp;
  }
  if (config.backupCodes !== undefined) {
    const backup: Record<string, unknown> = {};
    if (config.backupCodes.storeBackupCodes !== undefined) {
      backup.storeBackupCodes = config.backupCodes.storeBackupCodes;
    }
    if (config.backupCodes.amount !== undefined) {
      backup.amount = config.backupCodes.amount;
    }
    if (config.backupCodes.length !== undefined) {
      backup.length = config.backupCodes.length;
    }
    if (config.backupCodes.allowPasswordless !== undefined) {
      backup.allowPasswordless = config.backupCodes.allowPasswordless;
    }
    options.backupCodeOptions = backup;
  }
  return options;
}

type ReferenceOrganizationFactory = (
  options?: Record<string, unknown>,
) => unknown;

type ReferenceEmailOtpFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceEmailOtpFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceEmailOtpFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/email-otp");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    emailOTP?: ReferenceEmailOtpFactory;
    default?: unknown;
  };
  const factory =
    loaded.emailOTP ??
    (isRecord(loaded.default) &&
    typeof loaded.default.emailOTP === "function"
      ? (loaded.default.emailOTP as ReferenceEmailOtpFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference email-otp plugin is unavailable");
  }
  return factory;
}

type ReferenceMagicLinkFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceMagicLinkFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceMagicLinkFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/magic-link");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    magicLink?: ReferenceMagicLinkFactory;
    default?: unknown;
  };
  const factory =
    loaded.magicLink ??
    (isRecord(loaded.default) &&
    typeof loaded.default.magicLink === "function"
      ? (loaded.default.magicLink as ReferenceMagicLinkFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference magic-link plugin is unavailable");
  }
  return factory;
}

type ReferenceBearerFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceBearerFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceBearerFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/bearer");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    bearer?: ReferenceBearerFactory;
    default?: unknown;
  };
  const factory =
    loaded.bearer ??
    (isRecord(loaded.default) && typeof loaded.default.bearer === "function"
      ? (loaded.default.bearer as ReferenceBearerFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference bearer plugin is unavailable");
  }
  return factory;
}

function referenceBearerPluginOptions(
  config: ProfileBearerConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.requireSignature !== undefined) {
    options.requireSignature = config.requireSignature;
  }
  return options;
}

type ReferenceExpoFactory = (options?: Record<string, unknown>) => unknown;

async function loadReferenceExpoFactory(): Promise<ReferenceExpoFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/expo/dist/index.js");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    expo?: ReferenceExpoFactory;
    default?: unknown;
  };
  const factory =
    loaded.expo ??
    (isRecord(loaded.default) && typeof loaded.default.expo === "function"
      ? (loaded.default.expo as ReferenceExpoFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference expo plugin is unavailable");
  }
  return factory;
}

function referenceExpoPluginOptions(
  config: ProfileExpoConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.disableOriginOverride !== undefined) {
    options.disableOriginOverride = config.disableOriginOverride;
  }
  return options;
}

type ReferenceI18nFactory = (options: Record<string, unknown>) => unknown;

async function loadReferenceI18nFactory(): Promise<ReferenceI18nFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/i18n/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    i18n?: ReferenceI18nFactory;
    default?: unknown;
  };
  const factory =
    loaded.i18n ??
    (isRecord(loaded.default) && typeof loaded.default.i18n === "function"
      ? (loaded.default.i18n as ReferenceI18nFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference i18n plugin is unavailable");
  }
  return factory;
}

function referenceI18nPluginOptions(
  config: ProfileI18nConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {
    translations: config.translations,
  };
  if (config.defaultLocale !== undefined) {
    options.defaultLocale = config.defaultLocale;
  }
  if (config.detection !== undefined) {
    options.detection = [...config.detection];
  }
  if (config.localeCookie !== undefined) {
    options.localeCookie = config.localeCookie;
  }
  if (config.userLocaleField !== undefined) {
    options.userLocaleField = config.userLocaleField;
  }
  if (config.callback !== undefined) {
    const cb = config.callback;
    if (cb.kind === "header") {
      options.getLocale = (ctx: { headers?: Headers | null }) =>
        ctx.headers?.get(cb.name) ?? null;
    } else if (cb.kind === "query") {
      options.getLocale = (ctx: { request?: Request | null; query?: Record<string, unknown> }) => {
        if (ctx.request?.url) {
          try {
            return new URL(ctx.request.url).searchParams.get(cb.name);
          } catch {
            return null;
          }
        }
        const qv = ctx.query?.[cb.name];
        return typeof qv === "string" ? qv : null;
      };
    } else if (cb.kind === "fixed") {
      options.getLocale = () => cb.locale;
    }
  }
  return options;
}

type ReferenceTestUtilsFactory = (options?: Record<string, unknown>) => unknown;

type ReferenceTestHelpers = {
  createUser: (overrides?: Record<string, unknown>) => Record<string, unknown>;
  saveUser: (user: Record<string, unknown>) => Promise<Record<string, unknown>>;
  deleteUser: (userId: string) => Promise<void>;
  createOrganization?: (overrides?: Record<string, unknown>) => Record<string, unknown>;
  saveOrganization?: (org: Record<string, unknown>) => Promise<Record<string, unknown>>;
  deleteOrganization?: (orgId: string) => Promise<void>;
  addMember?: (opts: {
    userId: string;
    organizationId: string;
    role?: string;
  }) => Promise<Record<string, unknown>>;
  login: (opts: {
    userId: string;
    session?: Record<string, unknown>;
  }) => Promise<{
    session: Record<string, unknown>;
    user: Record<string, unknown>;
    headers: Headers;
    cookies: Array<Record<string, unknown>>;
    token: string;
  }>;
  getAuthHeaders: (opts: {
    userId: string;
    session?: Record<string, unknown>;
  }) => Promise<Headers>;
  getCookies: (opts: {
    userId: string;
    session?: Record<string, unknown>;
    domain?: string;
  }) => Promise<Array<Record<string, unknown>>>;
  getOTP?: (identifier: string) => string | undefined;
  clearOTPs?: () => void;
};

async function loadReferenceTestUtilsFactory(): Promise<ReferenceTestUtilsFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(
    cloneRoot,
    "packages/better-auth/dist/plugins/test-utils/index.mjs",
  );
  const loaded = (await import(pathToFileURL(entry).href)) as {
    testUtils?: ReferenceTestUtilsFactory;
    default?: unknown;
  };
  const factory =
    loaded.testUtils ??
    (isRecord(loaded.default) && typeof loaded.default.testUtils === "function"
      ? (loaded.default.testUtils as ReferenceTestUtilsFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference testUtils plugin is unavailable");
  }
  return factory;
}

const referenceOtpStore = new Map<string, string>();

const REFERENCE_OTP_PREFIXES = [
  "email-verification-otp-",
  "sign-in-otp-",
  "forget-password-otp-",
  "phone-verification-otp-",
] as const;

function recordReferenceHookOtp(verification: unknown): void {
  if (!isRecord(verification)) return;
  const rawIdentifier = verification.identifier;
  const rawValue = verification.value;
  if (typeof rawIdentifier !== "string" || typeof rawValue !== "string") return;
  const otpPart = rawValue.split(":")[0];
  if (!otpPart) return;
  let identifier = rawIdentifier;
  for (const prefix of REFERENCE_OTP_PREFIXES) {
    if (identifier.startsWith(prefix)) {
      identifier = identifier.slice(prefix.length);
      break;
    }
  }
  referenceOtpStore.set(identifier, otpPart);
}

function wrapReferenceTestUtilsPlugin(
  plugin: unknown,
  captureOTP: boolean,
): unknown {
  if (!captureOTP || !isRecord(plugin) || typeof plugin.init !== "function") {
    return plugin;
  }
  const origInit = plugin.init as (ctx: unknown) => unknown;
  return {
    ...plugin,
    init(ctx: unknown) {
      const initialized = origInit(ctx);
      if (!isRecord(initialized)) return initialized;
      const options = isRecord(initialized.options) ? initialized.options : null;
      const dbHooks =
        options && isRecord(options.databaseHooks) ? options.databaseHooks : null;
      const verHooks =
        dbHooks && isRecord(dbHooks.verification) ? dbHooks.verification : null;
      const createHooks =
        verHooks && isRecord(verHooks.create) ? verHooks.create : null;
      const origAfter =
        createHooks && typeof createHooks.after === "function"
          ? (createHooks.after as (row: unknown) => Promise<void> | void)
          : null;
      if (!origAfter) return initialized;
      return {
        ...initialized,
        options: {
          ...options,
          databaseHooks: {
            ...dbHooks,
            verification: {
              ...verHooks,
              create: {
                ...createHooks,
                async after(row: unknown) {
                  await origAfter(row);
                  recordReferenceHookOtp(row);
                },
              },
            },
          },
        },
      };
    },
  };
}

async function runReferenceTestUtilsDirect(
  ctx: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const helpers = ctx.test as ReferenceTestHelpers | undefined;
  if (!helpers) {
    throw new Error("Reference testUtils helpers are not enabled on this peer");
  }
  if (operation === "testUtils.createUser") {
    return helpers.createUser(input);
  }
  if (operation === "testUtils.saveUser") {
    const userObj = isRecord(input.user) ? input.user : input;
    return await helpers.saveUser(userObj);
  }
  if (operation === "testUtils.deleteUser") {
    const userId =
      typeof input.userId === "string"
        ? input.userId
        : typeof input.id === "string"
          ? input.id
          : "";
    await helpers.deleteUser(userId);
    return { ok: true };
  }
  if (operation === "testUtils.createOrganization") {
    if (!helpers.createOrganization) {
      throw new Error("organization plugin is not enabled");
    }
    return helpers.createOrganization(input);
  }
  if (operation === "testUtils.saveOrganization") {
    if (!helpers.saveOrganization) {
      throw new Error("organization plugin is not enabled");
    }
    const orgObj = isRecord(input.organization)
      ? input.organization
      : isRecord(input.org)
        ? input.org
        : input;
    return await helpers.saveOrganization(orgObj);
  }
  if (operation === "testUtils.deleteOrganization") {
    if (!helpers.deleteOrganization) {
      throw new Error("organization plugin is not enabled");
    }
    const orgId =
      typeof input.organizationId === "string"
        ? input.organizationId
        : typeof input.orgId === "string"
          ? input.orgId
          : typeof input.id === "string"
            ? input.id
            : "";
    await helpers.deleteOrganization(orgId);
    return { ok: true };
  }
  if (operation === "testUtils.addMember") {
    if (!helpers.addMember) {
      throw new Error("organization plugin is not enabled");
    }
    return await helpers.addMember({
      userId: typeof input.userId === "string" ? input.userId : "",
      organizationId:
        typeof input.organizationId === "string" ? input.organizationId : "",
      ...(typeof input.role === "string" ? { role: input.role } : {}),
    });
  }
  if (operation === "testUtils.login" || operation === "testUtils.fixture_login") {
    const result = await helpers.login({
      userId: typeof input.userId === "string" ? input.userId : "",
      ...(isRecord(input.session) ? { session: input.session } : {}),
    });
    const cookieHeader = result.headers.get("cookie") ?? "";
    const headers: Array<{ name: string; value: string }> = [];
    if (cookieHeader.length > 0) {
      headers.push({ name: "Cookie", value: cookieHeader });
    }
    return {
      token: result.token,
      cookieHeader,
      setCookieHeaders: [],
      headers,
      cookies: result.cookies,
      session: result.session,
      user: result.user,
    };
  }
  if (operation === "testUtils.getAuthHeaders") {
    const headers = await helpers.getAuthHeaders({
      userId: typeof input.userId === "string" ? input.userId : "",
      ...(isRecord(input.session) ? { session: input.session } : {}),
    });
    return { cookie: headers.get("cookie") ?? "" };
  }
  if (operation === "testUtils.getCookies") {
    return await helpers.getCookies({
      userId: typeof input.userId === "string" ? input.userId : "",
      ...(isRecord(input.session) ? { session: input.session } : {}),
      ...(typeof input.domain === "string" ? { domain: input.domain } : {}),
    });
  }
  if (operation === "testUtils.captureOTP") {
    const identifier =
      typeof input.identifier === "string" ? input.identifier : "";
    const otp = typeof input.otp === "string" ? input.otp : "";
    if (identifier.length > 0 && otp.length > 0) {
      referenceOtpStore.set(identifier, otp);
    }
    return { ok: true };
  }
  if (operation === "testUtils.getOTP") {
    const identifier =
      typeof input.identifier === "string" ? input.identifier : "";
    const captured =
      referenceOtpStore.get(identifier) ?? helpers.getOTP?.(identifier) ?? null;
    return { otp: captured };
  }
  if (operation === "testUtils.clearOTPs") {
    helpers.clearOTPs?.();
    referenceOtpStore.clear();
    return { ok: true };
  }
  if (operation === "testUtils.listOTPs") {
    const otps = Array.from(referenceOtpStore.entries()).map(
      ([identifier, otp]) => ({ identifier, otp }),
    );
    return { otps };
  }
  throw new Error(`Unknown testUtils direct operation: ${operation}`);
}

type ReferenceOpenApiFactory = (options?: Record<string, unknown>) => unknown;

async function loadReferenceOpenApiFactory(): Promise<ReferenceOpenApiFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(
    cloneRoot,
    "packages/better-auth/dist/plugins/open-api/index.mjs",
  );
  const loaded = (await import(pathToFileURL(entry).href)) as {
    openAPI?: ReferenceOpenApiFactory;
    default?: unknown;
  };
  const factory =
    loaded.openAPI ??
    (isRecord(loaded.default) && typeof loaded.default.openAPI === "function"
      ? (loaded.default.openAPI as ReferenceOpenApiFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference openAPI plugin is unavailable");
  }
  return factory;
}

function referenceOpenApiPluginOptions(
  config: ProfileOpenApiConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.path !== undefined) {
    options.path = config.path;
  }
  if (config.disableDefaultReference !== undefined) {
    options.disableDefaultReference = config.disableDefaultReference;
  }
  if (config.theme !== undefined) {
    options.theme = config.theme;
  }
  if (config.nonce !== undefined) {
    options.nonce = config.nonce;
  }
  return options;
}

async function runReferenceOpenApiDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("openApi.facade.");
  const prefix = isFacade ? "openApi.facade." : "openApi.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    generateOpenAPISchema: "generateOpenAPISchema",
    generateSchema: "generateOpenAPISchema",
    openAPIReference: "openAPIReference",
    reference: "openAPIReference",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown openApi direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    return {
      ok: false,
      status: 404,
      code: "not_found",
      message: "not found",
    };
  }
  const headers = referenceSessionHeaders(input);
  try {
    const response = (await (
      method as (args: Record<string, unknown>) => Promise<Response>
    ).call(authApi, { headers, asResponse: true })) as Response;
    const status = response.status;
    const contentType = response.headers.get("content-type") ?? "";
    const text = await response.text();
    if (status >= 400) {
      let parsed: Record<string, unknown> = {};
      if (text.length > 0) {
        try {
          const decoded = JSON.parse(text) as unknown;
          if (isRecord(decoded)) parsed = decoded;
        } catch {
          // Non-JSON error body
        }
      }
      return {
        ok: false,
        status,
        code: typeof parsed.code === "string" ? parsed.code : "",
        message: typeof parsed.message === "string" ? parsed.message : "",
      };
    }
    if (methodName === "generateOpenAPISchema") {
      const schema = JSON.parse(text) as unknown;
      return { ok: true, status, contentType, schema };
    }
    return { ok: true, status, contentType, html: text };
  } catch (error) {
    const status =
      isRecord(error) && typeof error.statusCode === "number"
        ? error.statusCode
        : 500;
    const body =
      isRecord(error) && isRecord(error.body) ? error.body : {};
    return {
      ok: false,
      status,
      code: typeof body.code === "string" ? body.code : "",
      message:
        typeof body.message === "string"
          ? body.message
          : error instanceof Error
            ? error.message
            : "",
    };
  }
}

type ReferenceElectronFactory = (options?: Record<string, unknown>) => unknown;

async function loadReferenceElectronFactory(): Promise<ReferenceElectronFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/electron/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    electron?: ReferenceElectronFactory;
    default?: unknown;
  };
  const factory =
    loaded.electron ??
    (isRecord(loaded.default) && typeof loaded.default.electron === "function"
      ? (loaded.default.electron as ReferenceElectronFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference electron plugin is unavailable");
  }
  return factory;
}

function referenceElectronPluginOptions(
  config: ProfileElectronConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.codeExpiresIn !== undefined) {
    options.codeExpiresIn = config.codeExpiresIn;
  }
  if (config.redirectCookieExpiresIn !== undefined) {
    options.redirectCookieExpiresIn = config.redirectCookieExpiresIn;
  }
  if (config.cookiePrefix !== undefined) {
    options.cookiePrefix = config.cookiePrefix;
  }
  if (config.clientID !== undefined) {
    options.clientID = config.clientID;
  }
  return options;
}

type ReferenceStripeFactory = (options?: Record<string, unknown>) => unknown;

async function loadReferenceStripeFactory(): Promise<{
  stripePlugin: ReferenceStripeFactory;
  StripeCtor: {
    new (apiKey: string, config?: Record<string, unknown>): Record<string, unknown>;
    createNodeHttpClient?: (agent?: unknown) => {
      makeRequest: (
        host: string,
        port: string | number,
        path: string,
        method: string,
        headers: Record<string, unknown>,
        requestData: string,
        protocol: string,
        timeout: number,
      ) => Promise<unknown>;
    };
  };
}> {
  const cloneRoot = await pinnedCloneRoot();
  const pluginEntry = resolve(cloneRoot, "packages/stripe/dist/index.mjs");
  const loaded = (await import(pathToFileURL(pluginEntry).href)) as {
    stripe?: ReferenceStripeFactory;
    default?: unknown;
  };
  const stripePlugin =
    loaded.stripe ??
    (isRecord(loaded.default) && typeof loaded.default.stripe === "function"
      ? (loaded.default.stripe as ReferenceStripeFactory)
      : undefined);
  if (typeof stripePlugin !== "function") {
    throw new Error("Reference stripe plugin is unavailable");
  }
  const stripeRequire = createRequire(
    resolve(cloneRoot, "packages/stripe/package.json"),
  );
  const stripePkg = stripeRequire(
    resolve(cloneRoot, "packages/stripe/node_modules/stripe/cjs/stripe.cjs.node.js"),
  ) as {
    default?: unknown;
    createNodeHttpClient?: unknown;
  };
  const StripeCtor = (stripePkg.default ?? stripePkg) as {
    new (apiKey: string, config?: Record<string, unknown>): Record<string, unknown>;
    createNodeHttpClient?: (agent?: unknown) => {
      makeRequest: (
        host: string,
        port: string | number,
        path: string,
        method: string,
        headers: Record<string, unknown>,
        requestData: string,
        protocol: string,
        timeout: number,
      ) => Promise<unknown>;
    };
  };
  return { stripePlugin, StripeCtor };
}

function referenceStripePluginOptions(
  config: ProfileStripeConfig,
  StripeCtor: {
    new (apiKey: string, config?: Record<string, unknown>): Record<string, unknown>;
    createNodeHttpClient?: (agent?: unknown) => {
      makeRequest: (
        host: string,
        port: string | number,
        path: string,
        method: string,
        headers: Record<string, unknown>,
        requestData: string,
        protocol: string,
        timeout: number,
      ) => Promise<unknown>;
    };
  },
  emitEffect?: (effect: Record<string, unknown>) => void,
): Record<string, unknown> {
  const apiKey = process.env[config.apiKeyEnv] ?? "";
  const webhookSecret = process.env[config.webhookSecretEnv] ?? "";
  const baseUrlRaw = config.apiBaseUrlEnv
    ? process.env[config.apiBaseUrlEnv] ?? "https://api.stripe.com"
    : "https://api.stripe.com";
  const parsedBase = new URL(baseUrlRaw);
  const protocol = parsedBase.protocol === "http:" ? "http" : "https";
  const port = parsedBase.port
    ? Number(parsedBase.port)
    : protocol === "https"
      ? 443
      : 80;
  const pathPrefix =
    parsedBase.pathname && parsedBase.pathname !== "/"
      ? parsedBase.pathname.replace(/\/+$/, "")
      : "";
  let httpsAgent: HttpsAgent | undefined;
  if (config.trustRootsEnv) {
    const caPath = process.env[config.trustRootsEnv];
    if (caPath) {
      const caPem = readFileSync(caPath, "utf8");
      httpsAgent = new HttpsAgent({ ca: caPem, keepAlive: false });
    }
  }
  const clientConfig: Record<string, unknown> = {
    host: parsedBase.hostname,
    port,
    protocol,
    maxNetworkRetries: 0,
  };
  if (StripeCtor.createNodeHttpClient && (httpsAgent || pathPrefix)) {
    const inner = StripeCtor.createNodeHttpClient(httpsAgent);
    if (pathPrefix) {
      const originalMakeRequest = inner.makeRequest.bind(inner);
      inner.makeRequest = (
        host,
        reqPort,
        reqPath,
        method,
        headers,
        requestData,
        reqProtocol,
        timeout,
      ) => {
        const normalizedPath = reqPath.startsWith("/") ? reqPath : `/${reqPath}`;
        return originalMakeRequest(
          host,
          reqPort,
          `${pathPrefix}${normalizedPath}`,
          method,
          headers,
          requestData,
          reqProtocol,
          timeout,
        );
      };
    }
    clientConfig.httpClient = inner;
  } else if (httpsAgent) {
    clientConfig.httpAgent = httpsAgent;
  }
  const stripeClient = new StripeCtor(apiKey || "sk_test_placeholder", clientConfig);
  if (
    config.webhookToleranceSeconds !== undefined &&
    isRecord(stripeClient.webhooks)
  ) {
    stripeClient.webhooks.DEFAULT_TOLERANCE = config.webhookToleranceSeconds;
  }

  const emitNamedEffects = (
    names: string[] | undefined,
    data: Record<string, unknown>,
  ): void => {
    if (!emitEffect || !names || names.length === 0) return;
    for (const name of names) {
      emitEffect({
        kind: "effect",
        effect: {
          kind: "hook",
          name,
          data,
        },
      });
    }
  };

  const options: Record<string, unknown> = {
    stripeClient,
    stripeWebhookSecret: webhookSecret,
  };
  if (config.createCustomerOnSignUp !== undefined) {
    options.createCustomerOnSignUp = config.createCustomerOnSignUp;
  }
  if (config.onCustomerCreateEffects && config.onCustomerCreateEffects.length > 0) {
    options.onCustomerCreate = async (data: {
      stripeCustomer?: { id?: string };
      user?: { id?: string; email?: string; stripeCustomerId?: string };
    }) => {
      emitNamedEffects(config.onCustomerCreateEffects, {
        customerId: data.stripeCustomer?.id ?? null,
        userId: data.user?.id ?? null,
      });
    };
  }
  if (config.onEventEffects && config.onEventEffects.length > 0) {
    options.onEvent = async (event: { id?: string; type?: string }) => {
      emitNamedEffects(config.onEventEffects, {
        eventId: event.id ?? null,
        eventType: event.type ?? null,
      });
    };
  }
  if (config.organization?.enabled) {
    const orgOpts: Record<string, unknown> = { enabled: true };
    if (
      config.organization.onCustomerCreateEffects &&
      config.organization.onCustomerCreateEffects.length > 0
    ) {
      orgOpts.onCustomerCreate = async (data: {
        stripeCustomer?: { id?: string };
        organization?: { id?: string; stripeCustomerId?: string };
      }) => {
        emitNamedEffects(config.organization?.onCustomerCreateEffects, {
          customerId: data.stripeCustomer?.id ?? null,
          organizationId: data.organization?.id ?? null,
        });
      };
    }
    options.organization = orgOpts;
  }
  if (config.subscription !== undefined) {
    if (!config.subscription.enabled) {
      options.subscription = { enabled: false };
    } else {
      const subCfg = config.subscription;
      const plans = (subCfg.plans ?? []).map((plan) => {
        const mapped: Record<string, unknown> = { name: plan.name };
        if (plan.priceId !== undefined) mapped.priceId = plan.priceId;
        if (plan.lookupKey !== undefined) mapped.lookupKey = plan.lookupKey;
        if (plan.annualDiscountPriceId !== undefined) {
          mapped.annualDiscountPriceId = plan.annualDiscountPriceId;
        }
        if (plan.annualDiscountLookupKey !== undefined) {
          mapped.annualDiscountLookupKey = plan.annualDiscountLookupKey;
        }
        if (plan.limits !== undefined) mapped.limits = plan.limits;
        if (plan.group !== undefined) mapped.group = plan.group;
        if (plan.seatPriceId !== undefined) mapped.seatPriceId = plan.seatPriceId;
        if (plan.prorationBehavior !== undefined) {
          mapped.prorationBehavior = plan.prorationBehavior;
        }
        if (plan.lineItems !== undefined) mapped.lineItems = plan.lineItems;
        if (plan.freeTrial !== undefined) {
          const ft: Record<string, unknown> = { days: plan.freeTrial.days };
          if (plan.freeTrial.onTrialStartEffects?.length) {
            ft.onTrialStart = async (subscription: { id?: string; plan?: string }) => {
              emitNamedEffects(plan.freeTrial?.onTrialStartEffects, {
                subscriptionId: subscription.id ?? null,
                plan: subscription.plan ?? null,
              });
            };
          }
          if (plan.freeTrial.onTrialEndEffects?.length) {
            ft.onTrialEnd = async (data: {
              subscription?: { id?: string; plan?: string };
            }) => {
              emitNamedEffects(plan.freeTrial?.onTrialEndEffects, {
                subscriptionId: data.subscription?.id ?? null,
                plan: data.subscription?.plan ?? null,
              });
            };
          }
          if (plan.freeTrial.onTrialExpiredEffects?.length) {
            ft.onTrialExpired = async (subscription: {
              id?: string;
              plan?: string;
            }) => {
              emitNamedEffects(plan.freeTrial?.onTrialExpiredEffects, {
                subscriptionId: subscription.id ?? null,
                plan: subscription.plan ?? null,
              });
            };
          }
          mapped.freeTrial = ft;
        }
        return mapped;
      });
      const subOpts: Record<string, unknown> = {
        enabled: true,
        plans,
      };
      if (subCfg.requireEmailVerification !== undefined) {
        subOpts.requireEmailVerification = subCfg.requireEmailVerification;
      }
      const mode = subCfg.authorizeReferenceMode ?? "none";
      if (mode !== "none") {
        subOpts.authorizeReference = async (
          data: {
            user: { id: string };
            referenceId: string;
            action: string;
          },
          ctx: {
            context: {
              adapter: {
                findOne: (q: {
                  model: string;
                  where: Array<{ field: string; value: string }>;
                }) => Promise<{ role?: string } | null>;
              };
            };
          },
        ): Promise<boolean> => {
          if (mode === "allow_all") return true;
          if (mode === "deny_all") return false;
          const member = await ctx.context.adapter.findOne({
            model: "member",
            where: [
              { field: "userId", value: data.user.id },
              { field: "organizationId", value: data.referenceId },
            ],
          });
          if (!member) return false;
          if (mode === "org_member") return true;
          const roles = String(member.role ?? "")
            .split(",")
            .map((r) => r.trim())
            .filter(Boolean);
          if (mode === "org_owner") return roles.includes("owner");
          return roles.includes("owner") || roles.includes("admin");
        };
      }
      if (subCfg.onSubscriptionCompleteEffects?.length) {
        subOpts.onSubscriptionComplete = async (data: {
          subscription?: { id?: string; plan?: string; status?: string };
          stripeSubscription?: { id?: string };
        }) => {
          emitNamedEffects(subCfg.onSubscriptionCompleteEffects, {
            subscriptionId: data.subscription?.id ?? null,
            stripeSubscriptionId: data.stripeSubscription?.id ?? null,
            plan: data.subscription?.plan ?? null,
            status: data.subscription?.status ?? null,
          });
        };
      }
      if (subCfg.onSubscriptionCreatedEffects?.length) {
        subOpts.onSubscriptionCreated = async (data: {
          subscription?: { id?: string; plan?: string; status?: string };
          stripeSubscription?: { id?: string };
        }) => {
          emitNamedEffects(subCfg.onSubscriptionCreatedEffects, {
            subscriptionId: data.subscription?.id ?? null,
            stripeSubscriptionId: data.stripeSubscription?.id ?? null,
            plan: data.subscription?.plan ?? null,
            status: data.subscription?.status ?? null,
          });
        };
      }
      if (subCfg.onSubscriptionUpdateEffects?.length) {
        subOpts.onSubscriptionUpdate = async (data: {
          subscription?: { id?: string; plan?: string; status?: string };
          stripeSubscription?: { id?: string };
        }) => {
          emitNamedEffects(subCfg.onSubscriptionUpdateEffects, {
            subscriptionId: data.subscription?.id ?? null,
            stripeSubscriptionId: data.stripeSubscription?.id ?? null,
            plan: data.subscription?.plan ?? null,
            status: data.subscription?.status ?? null,
          });
        };
      }
      if (subCfg.onSubscriptionCancelEffects?.length) {
        subOpts.onSubscriptionCancel = async (data: {
          subscription?: { id?: string; plan?: string; status?: string };
          stripeSubscription?: { id?: string };
        }) => {
          emitNamedEffects(subCfg.onSubscriptionCancelEffects, {
            subscriptionId: data.subscription?.id ?? null,
            stripeSubscriptionId: data.stripeSubscription?.id ?? null,
            plan: data.subscription?.plan ?? null,
            status: data.subscription?.status ?? null,
          });
        };
      }
      if (subCfg.onSubscriptionDeletedEffects?.length) {
        subOpts.onSubscriptionDeleted = async (data: {
          subscription?: { id?: string; plan?: string; status?: string };
          stripeSubscription?: { id?: string };
        }) => {
          emitNamedEffects(subCfg.onSubscriptionDeletedEffects, {
            subscriptionId: data.subscription?.id ?? null,
            stripeSubscriptionId: data.stripeSubscription?.id ?? null,
            plan: data.subscription?.plan ?? null,
            status: data.subscription?.status ?? null,
          });
        };
      }
      options.subscription = subOpts;
    }
  }
  if (config.schema !== undefined) {
    options.schema = config.schema;
  }
  return options;
}

type ReferenceOneTimeTokenFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceOneTimeTokenFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceOneTimeTokenFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/one-time-token");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    oneTimeToken?: ReferenceOneTimeTokenFactory;
    default?: unknown;
  };
  const factory =
    loaded.oneTimeToken ??
    (isRecord(loaded.default) &&
    typeof loaded.default.oneTimeToken === "function"
      ? (loaded.default.oneTimeToken as ReferenceOneTimeTokenFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference one-time-token plugin is unavailable");
  }
  return factory;
}

function referenceRandomTokenString(length: number): string {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_";
  const maxValid = Math.floor(256 / alphabet.length) * alphabet.length;
  let out = "";
  while (out.length < length) {
    for (const byte of randomBytes(Math.max(length * 2, 8))) {
      if (byte >= maxValid) continue;
      out += alphabet[byte % alphabet.length];
      if (out.length >= length) break;
    }
  }
  return out;
}

function referenceOneTimeTokenPluginOptions(
  config: ProfileOneTimeTokenConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.expiresIn !== undefined) options.expiresIn = config.expiresIn;
  if (config.disableClientRequest !== undefined) {
    options.disableClientRequest = config.disableClientRequest;
  }
  if (config.disableSetSessionCookie !== undefined) {
    options.disableSetSessionCookie = config.disableSetSessionCookie;
  }
  if (config.setOttHeaderOnNewSession !== undefined) {
    options.setOttHeaderOnNewSession = config.setOttHeaderOnNewSession;
  }
  if (config.storeToken !== undefined) {
    if (config.storeToken === "custom_hash") {
      options.storeToken = {
        type: "custom-hasher",
        hash: async (token: string) =>
          createHash("sha256").update(token).digest("hex"),
      };
    } else {
      options.storeToken = config.storeToken;
    }
  }
  if (
    config.generateToken !== undefined &&
    config.generateToken.kind !== "default"
  ) {
    const generator = config.generateToken;
    const value = generator.value ?? "";
    if (generator.kind === "fixed") {
      options.generateToken = () => value;
    } else if (generator.kind === "suffix") {
      options.generateToken = () => `${referenceRandomTokenString(32)}${value}`;
    } else {
      options.generateToken = () => `${value}${referenceRandomTokenString(32)}`;
    }
  }
  return options;
}

type ReferenceApiKeyFactory = (
  configurations?: unknown,
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceApiKeyFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceApiKeyFactory> {
  const entry = resolve(
    dirname(cloneRequire.resolve("better-auth")),
    "../../api-key/dist/index.mjs",
  );
  const loaded = (await import(pathToFileURL(entry).href)) as {
    apiKey?: ReferenceApiKeyFactory;
    default?: unknown;
  };
  const factory =
    loaded.apiKey ??
    (isRecord(loaded.default) && typeof loaded.default.apiKey === "function"
      ? (loaded.default.apiKey as ReferenceApiKeyFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference api-key plugin is unavailable");
  }
  return factory;
}

function referenceApiKeyRandomString(length: number): string {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const maxValid = Math.floor(256 / alphabet.length) * alphabet.length;
  let out = "";
  while (out.length < length) {
    for (const byte of randomBytes(Math.max(length * 2, 8))) {
      if (byte >= maxValid) continue;
      out += alphabet[byte % alphabet.length];
      if (out.length >= length) break;
    }
  }
  return out;
}

function referenceApiKeyConfigurationOptions(
  config: ProfileApiKeyConfiguration,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.configId !== undefined) options.configId = config.configId;
  if (config.apiKeyHeaders !== undefined) {
    options.apiKeyHeaders = config.apiKeyHeaders;
  }
  if (config.disableKeyHashing !== undefined) {
    options.disableKeyHashing = config.disableKeyHashing;
  }
  if (config.startingCharactersConfig !== undefined) {
    options.startingCharactersConfig = config.startingCharactersConfig;
  }
  if (config.defaultKeyLength !== undefined) {
    options.defaultKeyLength = config.defaultKeyLength;
  }
  if (config.defaultPrefix !== undefined) {
    options.defaultPrefix = config.defaultPrefix;
  }
  if (config.maximumPrefixLength !== undefined) {
    options.maximumPrefixLength = config.maximumPrefixLength;
  }
  if (config.minimumPrefixLength !== undefined) {
    options.minimumPrefixLength = config.minimumPrefixLength;
  }
  if (config.requireName !== undefined) options.requireName = config.requireName;
  if (config.maximumNameLength !== undefined) {
    options.maximumNameLength = config.maximumNameLength;
  }
  if (config.minimumNameLength !== undefined) {
    options.minimumNameLength = config.minimumNameLength;
  }
  if (config.enableMetadata !== undefined) {
    options.enableMetadata = config.enableMetadata;
  }
  if (config.keyExpiration !== undefined) {
    options.keyExpiration = config.keyExpiration;
  }
  if (config.rateLimit !== undefined) options.rateLimit = config.rateLimit;
  if (config.enableSessionForAPIKeys !== undefined) {
    options.enableSessionForAPIKeys = config.enableSessionForAPIKeys;
  }
  if (config.permissions?.defaultPermissions !== undefined) {
    options.permissions = {
      defaultPermissions: config.permissions.defaultPermissions,
    };
  }
  if (config.references !== undefined) options.references = config.references;
  if (config.keyGenerator !== undefined && config.keyGenerator.kind !== "default") {
    const generator = config.keyGenerator;
    const value = generator.value ?? "";
    if (generator.kind === "fixed") {
      options.customKeyGenerator = () => value;
    } else if (generator.kind === "prefix") {
      options.customKeyGenerator = ({ length }: { length: number }) =>
        `${value}${referenceApiKeyRandomString(length)}`;
    } else {
      options.customKeyGenerator = ({ length }: { length: number }) =>
        `${referenceApiKeyRandomString(length)}${value}`;
    }
  }
  return options;
}

function referenceApiKeySchemaOption(
  config: ProfileApiKeyConfig,
): Record<string, unknown> | undefined {
  const schema = config.schema?.apikey;
  if (!schema) return undefined;
  return {
    apikey: {
      ...(schema.modelName !== undefined ? { modelName: schema.modelName } : {}),
      ...(schema.fields !== undefined ? { fields: schema.fields } : {}),
    },
  };
}

function referenceApiKeyPluginArgs(
  config: ProfileApiKeyConfig,
): [unknown, Record<string, unknown> | undefined] {
  const schema = referenceApiKeySchemaOption(config);
  if (config.configurations !== undefined) {
    const configurations = config.configurations.map((entry) =>
      referenceApiKeyConfigurationOptions(entry),
    );
    return [configurations, schema ? { schema } : undefined];
  }
  const options = referenceApiKeyConfigurationOptions(config);
  if (schema) options.schema = schema;
  return [options, undefined];
}

type ReferenceJwtFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceJwtFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceJwtFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/jwt");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    jwt?: ReferenceJwtFactory;
    default?: unknown;
  };
  const factory =
    loaded.jwt ??
    (isRecord(loaded.default) && typeof loaded.default.jwt === "function"
      ? (loaded.default.jwt as ReferenceJwtFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference jwt plugin is unavailable");
  }
  return factory;
}

type ReferencePasskeyFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferencePasskeyFactory(
  _cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferencePasskeyFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/passkey/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    passkey?: ReferencePasskeyFactory;
    default?: unknown;
  };
  const factory =
    loaded.passkey ??
    (isRecord(loaded.default) &&
    typeof loaded.default.passkey === "function"
      ? (loaded.default.passkey as ReferencePasskeyFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference passkey plugin is unavailable");
  }
  return factory;
}

function referencePasskeySchemaOption(
  config: ProfilePasskeyConfig,
): Record<string, unknown> | undefined {
  const schema = config.schema?.passkey;
  if (!schema) return undefined;
  return {
    passkey: {
      ...(schema.modelName !== undefined ? { modelName: schema.modelName } : {}),
      ...(schema.fields !== undefined ? { fields: schema.fields } : {}),
    },
  };
}

function referencePasskeyPluginOptions(
  config: ProfilePasskeyConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.rpID !== undefined) options.rpID = config.rpID;
  if (config.rpName !== undefined) options.rpName = config.rpName;
  if (config.origin !== undefined) {
    options.origin = Array.isArray(config.origin)
      ? [...config.origin]
      : config.origin;
  }
  if (config.authenticatorSelection !== undefined) {
    options.authenticatorSelection = { ...config.authenticatorSelection };
  }
  if (config.advanced !== undefined) {
    options.advanced = {
      ...(config.advanced.webAuthnChallengeCookie !== undefined
        ? { webAuthnChallengeCookie: config.advanced.webAuthnChallengeCookie }
        : {}),
    };
  }
  if (config.registration !== undefined) {
    const registration: Record<string, unknown> = {};
    const reg = config.registration;
    if (reg.supportedAlgorithmIDs !== undefined) {
      registration.supportedAlgorithmIDs = [...reg.supportedAlgorithmIDs];
    }
    if (reg.requireSession !== undefined) {
      registration.requireSession = reg.requireSession;
    }
    if (reg.resolveUser !== undefined) {
      const resolve = reg.resolveUser;
      registration.resolveUser = async (args: {
        ctx: { context?: { internalAdapter?: Record<string, any> } };
      }): Promise<unknown> => {
        const internal = args?.ctx?.context?.internalAdapter;
        if (resolve.kind === "fixed") {
          return {
            id: resolve.id,
            name: resolve.name,
            ...(resolve.displayName !== undefined
              ? { displayName: resolve.displayName }
              : {}),
          };
        }
        if (resolve.kind === "existing_email") {
          const found = await internal?.findUserByEmail?.(resolve.email);
          const user = found?.user ?? found;
          if (!user?.id) return undefined;
          const label = user.name || user.email || user.id;
          return { id: user.id, name: label, displayName: label };
        }
        if (resolve.kind === "existing_id") {
          const user = await internal?.findUserById?.(resolve.id);
          if (!user?.id) return undefined;
          const label = user.name || user.email || user.id;
          return { id: user.id, name: label, displayName: label };
        }
        return undefined;
      };
    }
    if (reg.afterVerification !== undefined) {
      const after = reg.afterVerification;
      registration.afterVerification = async (args: {
        ctx: { context?: { internalAdapter?: Record<string, any> } };
      }): Promise<unknown> => {
        if (after.fail) {
          throw new Error("synthetic afterVerification failure");
        }
        let createdId: string | undefined;
        if (after.createUser !== undefined) {
          const internal = args?.ctx?.context?.internalAdapter;
          const created = await internal?.createUser?.(
            {
              name: after.createUser.name,
              email: after.createUser.email,
            },
            { method: "passkey" },
          );
          createdId = created?.id;
        }
        const result: Record<string, unknown> = {};
        const userId = after.userId ?? createdId;
        if (userId !== undefined) result.userId = userId;
        if (after.name !== undefined) result.name = after.name;
        return result;
      };
    }
    if (reg.extensions !== undefined) {
      registration.extensions = JSON.parse(JSON.stringify(reg.extensions));
    }
    options.registration = registration;
  }
  if (config.authentication !== undefined) {
    const authentication: Record<string, unknown> = {};
    if (config.authentication.extensions !== undefined) {
      authentication.extensions = JSON.parse(
        JSON.stringify(config.authentication.extensions),
      );
    }
    if (config.authentication.afterVerification !== undefined) {
      const fail = config.authentication.afterVerification.fail === true;
      authentication.afterVerification = async (): Promise<void> => {
        if (fail) throw new Error("synthetic authentication afterVerification failure");
      };
    }
    options.authentication = authentication;
  }
  const schema = referencePasskeySchemaOption(config);
  if (schema !== undefined) options.schema = schema;
  return options;
}

type ReferenceSiweFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceSiweFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceSiweFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    siwe?: ReferenceSiweFactory;
    default?: unknown;
  };
  const factory =
    loaded.siwe ??
    (isRecord(loaded.default) && typeof loaded.default.siwe === "function"
      ? (loaded.default.siwe as ReferenceSiweFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference siwe plugin is unavailable");
  }
  return factory;
}

function referenceSiwePluginOptions(
  config: ProfileSiweConfig,
): Record<string, unknown> {
  const nonceConfig = config.nonce ?? { kind: "default" };
  const options: Record<string, unknown> = {
    domain: config.domain,
    async getNonce(): Promise<string> {
      if (nonceConfig.kind === "default") return siweRandomNonce(17);
      if (nonceConfig.kind === "fixed") return nonceConfig.value ?? "";
      if (nonceConfig.kind === "prefix") {
        return `${nonceConfig.value ?? ""}${siweRandomNonce(17)}`;
      }
      return `${siweRandomNonce(17)}${nonceConfig.value ?? ""}`;
    },
    async verifyMessage(args: {
      message?: unknown;
      signature?: unknown;
      address?: unknown;
    }): Promise<boolean> {
      if (
        typeof args.message !== "string" ||
        typeof args.signature !== "string" ||
        typeof args.address !== "string"
      ) {
        return false;
      }
      try {
        return siweVerifyMessage(args.message, args.signature, args.address);
      } catch {
        return false;
      }
    },
  };
  if (config.emailDomainName !== undefined) {
    options.emailDomainName = config.emailDomainName;
  }
  if (config.anonymous !== undefined) options.anonymous = config.anonymous;
  if (config.ensLookup !== undefined) {
    const records = config.ensLookup.map((record) => ({ ...record }));
    options.ensLookup = async (args: { walletAddress?: unknown }) => {
      if (typeof args.walletAddress !== "string") return undefined;
      const wanted = args.walletAddress.toLowerCase();
      const record = records.find(
        (entry) => entry.walletAddress.toLowerCase() === wanted,
      );
      if (!record) return undefined;
      return {
        ...(record.name !== undefined ? { name: record.name } : {}),
        ...(record.avatar !== undefined ? { avatar: record.avatar } : {}),
      };
    };
  }
  if (config.schema?.walletAddress !== undefined) {
    const schema = config.schema.walletAddress;
    options.schema = {
      walletAddress: {
        ...(schema.modelName !== undefined
          ? { modelName: schema.modelName }
          : {}),
        ...(schema.fields !== undefined ? { fields: schema.fields } : {}),
      },
    };
  }
  return options;
}

type ReferenceDeviceAuthorizationFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceDeviceAuthorizationFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceDeviceAuthorizationFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    deviceAuthorization?: ReferenceDeviceAuthorizationFactory;
    default?: unknown;
  };
  const factory =
    loaded.deviceAuthorization ??
    (isRecord(loaded.default) &&
    typeof loaded.default.deviceAuthorization === "function"
      ? (loaded.default.deviceAuthorization as ReferenceDeviceAuthorizationFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference device-authorization plugin is unavailable");
  }
  return factory;
}

function referenceDeviceAuthorizationGenerator(
  generator: NonNullable<
    ProfileDeviceAuthorizationConfig["generateDeviceCode"]
  >,
): () => string {
  if (generator.kind === "fixed") {
    return () => generator.value;
  }
  if (generator.kind === "sequence") {
    let index = 0;
    return () => {
      const value =
        generator.values[Math.min(index, generator.values.length - 1)] ?? "";
      index += 1;
      return value;
    };
  }
  return () => "";
}

function referenceDeviceAuthorizationPluginOptions(
  config: ProfileDeviceAuthorizationConfig,
  emitEffect?: (effect: Record<string, unknown>) => void,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.expiresIn !== undefined) options.expiresIn = config.expiresIn;
  if (config.interval !== undefined) options.interval = config.interval;
  if (config.deviceCodeLength !== undefined) {
    options.deviceCodeLength = config.deviceCodeLength;
  }
  if (config.userCodeLength !== undefined) {
    options.userCodeLength = config.userCodeLength;
  }
  if (config.generateDeviceCode !== undefined) {
    options.generateDeviceCode = referenceDeviceAuthorizationGenerator(
      config.generateDeviceCode,
    );
  }
  if (config.generateUserCode !== undefined) {
    options.generateUserCode = referenceDeviceAuthorizationGenerator(
      config.generateUserCode,
    );
  }
  if (config.clients !== undefined) {
    const clients = new Set(config.clients);
    options.validateClient = async (clientId: string) => clients.has(clientId);
  }
  if (config.verificationUri !== undefined) {
    options.verificationUri = config.verificationUri;
  }
  if (config.onDeviceAuthRequest !== undefined && emitEffect !== undefined) {
    const effectName = config.onDeviceAuthRequest;
    options.onDeviceAuthRequest = async (
      clientId: string,
      scope: string | undefined,
    ) => {
      emitEffect({
        kind: "hook",
        name: effectName,
        data: {
          clientId,
          ...(scope !== undefined ? { scope } : {}),
        },
      });
    };
  }
  if (config.schema?.deviceCode !== undefined) {
    const schema = config.schema.deviceCode;
    options.schema = {
      deviceCode: {
        ...(schema.modelName !== undefined
          ? { modelName: schema.modelName }
          : {}),
        ...(schema.fields !== undefined ? { fields: schema.fields } : {}),
      },
    };
  }
  return options;
}

type ReferenceOAuthProviderFactory = (
  options: Record<string, unknown>,
) => unknown;

async function loadReferenceOAuthProviderFactory(
  _cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceOAuthProviderFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/oauth-provider/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    oauthProvider?: ReferenceOAuthProviderFactory;
    default?: unknown;
  };
  const factory =
    loaded.oauthProvider ??
    (isRecord(loaded.default) &&
    typeof loaded.default.oauthProvider === "function"
      ? (loaded.default.oauthProvider as ReferenceOAuthProviderFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference oauth-provider plugin is unavailable");
  }
  return factory;
}

type ReferenceMcpModule = {
  mcp: (options: Record<string, unknown>) => unknown;
  createMcpProtectedRequestHandler: (
    options: Record<string, unknown>,
    handler: (request: Request, claims: Record<string, unknown>) => Promise<Response>,
  ) => (request: Request) => Promise<Response>;
};

async function loadReferenceMcpModule(): Promise<ReferenceMcpModule> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/mcp/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as Record<string, unknown>;
  if (typeof loaded.mcp !== "function" || typeof loaded.createMcpProtectedRequestHandler !== "function") {
    throw new Error("Reference mcp plugin is unavailable");
  }
  return loaded as unknown as ReferenceMcpModule;
}

type ReferenceCimdModule = {
  cimd: (options: Record<string, unknown>) => unknown;
};

async function loadReferenceCimdModule(): Promise<ReferenceCimdModule> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/cimd/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as Record<string, unknown>;
  if (typeof loaded.cimd !== "function") {
    throw new Error("Reference cimd plugin is unavailable");
  }
  return loaded as unknown as ReferenceCimdModule;
}

type ReferenceScimModule = {
  scim: (options: Record<string, unknown>) => unknown;
  acquireActiveSCIMUserLink: (
    reference: { connectionId: string; externalId: string },
    context: { database: Record<string, unknown> },
  ) => Promise<{ scimUserId: string; userId: string } | null>;
};

let referenceScimModuleCache: ReferenceScimModule | null = null;
let referenceScimDynamicState: Array<Record<string, unknown>> | null = null;

async function loadReferenceScimModule(): Promise<ReferenceScimModule> {
  if (referenceScimModuleCache) return referenceScimModuleCache;
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/scim/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as Record<
    string,
    unknown
  >;
  if (
    typeof loaded.scim !== "function" ||
    typeof loaded.acquireActiveSCIMUserLink !== "function"
  ) {
    throw new Error("Reference scim plugin is unavailable");
  }
  referenceScimModuleCache = loaded as unknown as ReferenceScimModule;
  return referenceScimModuleCache;
}

function initReferenceScimDynamicState(config: ProfileScimConfig): void {
  const now = Date.now();
  referenceScimDynamicState = (config.dynamicCredentials ?? []).map((entry) => ({
    ...entry,
    ...(entry.expiresInSeconds !== undefined
      ? { expiresAtMs: now + entry.expiresInSeconds * 1000 }
      : {}),
  }));
}

function referenceScimPlugin(
  scimModule: ReferenceScimModule,
  config: ProfileScimConfig,
): unknown {
  const plugin = scimModule.scim(referenceScimPluginOptions(config)) as Record<
    string,
    unknown
  >;
  if (config.schema === undefined) return plugin;
  const schema = isRecord(plugin.schema)
    ? { ...(plugin.schema as Record<string, unknown>) }
    : {};
  for (const [model, override] of Object.entries(config.schema)) {
    if (!override) continue;
    const base = schema[model];
    if (!isRecord(base)) continue;
    const baseFields = isRecord(base.fields)
      ? (base.fields as Record<string, unknown>)
      : {};
    const fields: Record<string, unknown> = { ...baseFields };
    for (const [canonical, column] of Object.entries(override.fields ?? {})) {
      const field = fields[canonical];
      if (isRecord(field)) {
        fields[canonical] = { ...field, fieldName: column };
      }
    }
    schema[model] = {
      ...base,
      ...(override.modelName !== undefined
        ? { modelName: override.modelName }
        : {}),
      fields,
    };
  }
  plugin.schema = schema;
  return plugin;
}

function referenceScimPluginOptions(
  config: ProfileScimConfig,
): Record<string, unknown> {
  const ALL_SCOPES = [
    "scim.users.read",
    "scim.users.write",
    "scim.groups.read",
    "scim.groups.write",
  ];
  const options: Record<string, unknown> = {
    connections: (config.connections ?? []).map((connection) => ({
      id: connection.id,
      ...(connection.provisioningDomainId !== undefined
        ? { provisioningDomainId: connection.provisioningDomainId }
        : {}),
      credentials: connection.credentials.map((credential) => ({
        type: "bearer",
        id: credential.id,
        token: credential.token,
        ...(credential.scopes !== undefined
          ? { scopes: [...credential.scopes] }
          : {}),
        ...(credential.expiresInSeconds !== undefined
          ? {
              expiresAt: new Date(
                Date.now() + credential.expiresInSeconds * 1000,
              ),
            }
          : {}),
      })),
    })),
  };
  if (config.managedConnections !== undefined) {
    options.managedConnections = {
      credentialHashSecret:
        config.managedConnections.credentialHashSecret ??
        "scim-managed-test-secret-at-least-32-characters",
      ...(config.managedConnections.maxActiveCredentials !== undefined
        ? {
            maxActiveCredentials:
              config.managedConnections.maxActiveCredentials,
          }
        : {}),
      ...(config.managedConnections.lastUsedWriteIntervalSeconds !== undefined
        ? {
            lastUsedWriteIntervalSeconds:
              config.managedConnections.lastUsedWriteIntervalSeconds,
          }
        : {}),
    };
  }
  if (config.dynamicCredentials !== undefined) {
    initReferenceScimDynamicState(config);
    options.authentication = {
      verifyBearerToken: async (input: Record<string, unknown>) => {
        const token = typeof input.token === "string" ? input.token : "";
        const entries = referenceScimDynamicState ?? [];
        const entry = entries.find((candidate) => candidate.token === token);
        if (!entry) return null;
        const kind = typeof entry.kind === "string" ? entry.kind : "declared";
        if (kind === "throw") {
          throw new Error("SCIM bearer verifier unavailable");
        }
        if (kind === "null") return null;
        if (kind === "invalid") {
          return {
            connectionId: "",
            credentialId: "",
            scopes: [],
          };
        }
        const scopes = Array.isArray(entry.scopes)
          ? entry.scopes
          : ALL_SCOPES;
        const expiresAtMs =
          typeof entry.expiresAtMs === "number" ? entry.expiresAtMs : undefined;
        const expiresAt =
          expiresAtMs === undefined ? undefined : new Date(expiresAtMs);
        const base = {
          credentialId:
            typeof entry.credentialId === "string"
              ? entry.credentialId
              : `dynamic-${token}`,
          scopes,
          ...(expiresAt !== undefined ? { expiresAt } : {}),
        };
        if (kind === "ambiguous") {
          return {
            ...base,
            connectionId:
              typeof entry.connectionId === "string"
                ? entry.connectionId
                : "dynamic-connection",
            connection: isRecord(entry.connection)
              ? entry.connection
              : {
                  id:
                    typeof entry.connectionId === "string"
                      ? entry.connectionId
                      : "dynamic-connection",
                  provisioningDomainId:
                    typeof entry.provisioningDomainId === "string"
                      ? entry.provisioningDomainId
                      : "dynamic-domain",
                },
          };
        }
        if (kind === "resolved") {
          const connection = isRecord(entry.connection)
            ? entry.connection
            : {
                id:
                  typeof entry.connectionId === "string"
                    ? entry.connectionId
                    : "dynamic-connection",
                provisioningDomainId:
                  typeof entry.provisioningDomainId === "string"
                    ? entry.provisioningDomainId
                    : "dynamic-domain",
              };
          return { ...base, connection };
        }
        return {
          ...base,
          connectionId:
            typeof entry.connectionId === "string"
              ? entry.connectionId
              : "dynamic-connection",
        };
      },
    };
  }
  if (config.identity !== undefined) {
    const identity: Record<string, unknown> = {};
    const mode = config.identity.resolveMode ?? "create";
    const linkProfile = config.identity.linkProfile ?? "preserve";
    const linkEmails = config.identity.linkEmails;
    if (mode !== "create") {
      identity.resolveUser = async (
        input: Record<string, unknown>,
        context: { database: Record<string, unknown> },
      ) => {
        const resource = isRecord(input.resource) ? input.resource : {};
        const primaryEmail =
          typeof resource.primaryEmail === "string"
            ? resource.primaryEmail
            : "";
        if (mode === "reject") {
          throw new Error(
            config.identity?.rejectMessage ?? "SCIM identity resolution rejected",
          );
        }
        if (
          linkEmails !== undefined &&
          !linkEmails.includes(primaryEmail)
        ) {
          return { action: "create" };
        }
        const findOne = context.database.findOne as (
          query: Record<string, unknown>,
        ) => Promise<Record<string, unknown> | null>;
        const user = await findOne({
          model: "user",
          where: [{ field: "email", value: primaryEmail }],
        });
        if (!user || typeof user.id !== "string") {
          return { action: "create" };
        }
        return {
          action: "link",
          userId: user.id,
          profile: linkProfile,
        };
      };
    }
    if (Object.keys(identity).length > 0) options.identity = identity;
  }
  if (config.organizationProjection?.enabled) {
    const projection = config.organizationProjection;
    const defaultRole = projection.defaultRole ?? "member";
    const mappings = projection.roleMappings ?? [];
    const projected = new Set<string>();
    const mapRoles = (source: Record<string, unknown>): string[] => {
      for (const mapping of mappings) {
        const externalMatch =
          mapping.groupExternalId !== undefined &&
          source.externalId === mapping.groupExternalId;
        const displayMatch =
          mapping.groupDisplayName !== undefined &&
          source.displayName === mapping.groupDisplayName;
        if (externalMatch || displayMatch) return [...mapping.roles];
      }
      return [defaultRole];
    };
    options.projection = {
      roles: {
        map: ({ source }: { source: Record<string, unknown> }) => mapRoles(source),
        exists: () => true,
      },
      reconcileUser: async (
        state: Record<string, unknown>,
        context: { database: Record<string, unknown> },
      ) => {
        const provisioningDomainId =
          typeof state.provisioningDomainId === "string"
            ? state.provisioningDomainId
            : "";
        const userId = typeof state.userId === "string" ? state.userId : "";
        if (!provisioningDomainId || !userId) return;
        const key = `${provisioningDomainId}:${userId}`;
        const grants = Array.isArray(state.grants) ? state.grants : [];
        const roles = [
          ...new Set(
            grants
              .map((grant) =>
                isRecord(grant) && typeof grant.role === "string"
                  ? grant.role
                  : "",
              )
              .filter((role) => role.length > 0),
          ),
        ].sort();
        const database = context.database;
        const findOne = database.findOne as (
          query: Record<string, unknown>,
        ) => Promise<Record<string, unknown> | null>;
        const findMany = database.findMany as (
          query: Record<string, unknown>,
        ) => Promise<Array<Record<string, unknown>>>;
        const create = database.create as (
          query: Record<string, unknown>,
        ) => Promise<unknown>;
        const update = database.update as (
          query: Record<string, unknown>,
        ) => Promise<unknown>;
        const deleteMany = database.deleteMany as (
          query: Record<string, unknown>,
        ) => Promise<unknown>;
        const where = [
          { field: "organizationId", value: provisioningDomainId },
          { field: "userId", value: userId },
        ];
        const existing = await findOne({ model: "member", where });
        const active = state.active === true;
        if (active && roles.length > 0) {
          projected.add(key);
          if (existing && typeof existing.id === "string") {
            await update({
              model: "member",
              where: [{ field: "id", value: existing.id }],
              update: { role: roles.join(",") },
            });
          } else {
            await create({
              model: "member",
              data: {
                organizationId: provisioningDomainId,
                userId,
                role: roles.join(","),
                createdAt: new Date(),
              },
            });
          }
          return;
        }
        if (existing) {
          const scimSources = await findMany({
            model: "scimUser",
            where: [
              { field: "userId", value: userId },
              { field: "provisioningDomainId", value: provisioningDomainId },
            ],
            limit: 1,
          });
          const scimSubject = await findOne({
            model: "scimSubject",
            where: [{ field: "userId", value: userId }],
          });
          if (scimSources.length > 0 || scimSubject !== null || projected.has(key)) {
            projected.delete(key);
            await deleteMany({ model: "member", where });
          }
        }
      },
    };
  }
  if (config.compatibility !== undefined) {
    options.compatibility = {
      ...(config.compatibility.microsoftEntra !== undefined
        ? { microsoftEntra: { ...config.compatibility.microsoftEntra } }
        : {}),
    };
  }
  if (config.schema !== undefined) {
    const schema: Record<string, unknown> = {};
    for (const [model, entry] of Object.entries(config.schema)) {
      if (!entry) continue;
      schema[model] = {
        ...(entry.modelName !== undefined ? { modelName: entry.modelName } : {}),
        ...(entry.fields !== undefined ? { fields: { ...entry.fields } } : {}),
      };
    }
    if (Object.keys(schema).length > 0) options.schema = schema;
  }
  return options;
}

type ReferenceSsoFactory = (
  options: Record<string, unknown>,
) => unknown;

async function loadReferenceSsoFactory(): Promise<ReferenceSsoFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/sso/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    sso?: ReferenceSsoFactory;
    default?: unknown;
  };
  const factory =
    loaded.sso ??
    (isRecord(loaded.default) && typeof loaded.default.sso === "function"
      ? (loaded.default.sso as ReferenceSsoFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference sso plugin is unavailable");
  }
  return factory;
}

/**
 * Test-only controlled HTTPS transport for reference CIMD discovery. The
 * document hostname is resolved to the pairing-scoped local peer; certificate
 * trust comes from NODE_EXTRA_CA_CERTS (profile oauth trust roots).
 */
async function referenceCimdFetch(
  input: string | URL | Request,
  init?: RequestInit,
): Promise<Response> {
  const rawUrl =
    typeof input === "string"
      ? input
      : input instanceof URL
        ? input.href
        : input.url;
  const url = new URL(rawUrl);
  if (url.protocol !== "https:") {
    throw new TypeError("CIMD Node transport requires an HTTPS URL");
  }
  const method = (init?.method ?? "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    throw new TypeError("CIMD Node transport supports only GET and HEAD");
  }
  const headers: Record<string, string> = {};
  if (init?.headers) {
    new Headers(init.headers).forEach((value, key) => {
      headers[key] = value;
    });
  }
  headers.host = url.host;
  const signal = init?.signal ?? undefined;
  return await new Promise<Response>((resolveFetch, rejectFetch) => {
    const req = httpsRequest(
      url,
      {
        method,
        headers,
        agent: false,
        servername: /^\d+\.\d+\.\d+\.\d+$/.test(url.hostname) || url.hostname.startsWith("[")
          ? undefined
          : url.hostname,
        lookup: (_hostname, options, callback) => {
          const anyOptions = options as { all?: boolean };
          if (anyOptions.all) {
            callback(null, [{ address: "127.0.0.1", family: 4 }] as never);
          } else {
            callback(null, "127.0.0.1", 4);
          }
        },
        signal,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size <= 1_048_576) chunks.push(chunk);
        });
        res.on("end", () => {
          const status = res.statusCode ?? 500;
          const responseHeaders = new Headers();
          for (const [key, value] of Object.entries(res.headers)) {
            if (Array.isArray(value)) {
              for (const item of value) responseHeaders.append(key, item);
            } else if (typeof value === "string") {
              responseHeaders.append(key, value);
            }
          }
          const bodyless = method === "HEAD" || status === 204 || status === 205 || status === 304;
          resolveFetch(
            new Response(bodyless ? null : Buffer.concat(chunks), {
              status,
              headers: responseHeaders,
            }),
          );
        });
        res.on("error", rejectFetch);
      },
    );
    req.on("error", rejectFetch);
    req.end();
  });
}

function referenceCimdPluginOptions(
  config: ProfileCimdConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {
    fetchClientMetadataResource: referenceCimdFetch,
  };
  if (config.metadataProfile !== undefined) options.metadataProfile = config.metadataProfile;
  if (config.metadataRevalidationInterval !== undefined) {
    options.metadataRevalidationInterval = config.metadataRevalidationInterval;
  }
  if (config.metadataStaleIfError !== undefined) {
    options.metadataStaleIfError = config.metadataStaleIfError;
  }
  if (config.maxCacheEntries !== undefined) options.maxCacheEntries = config.maxCacheEntries;
  if (config.originBoundFields !== undefined) options.originBoundFields = [...config.originBoundFields];
  if (config.metadataFetchPolicy !== undefined) {
    options.metadataFetchPolicy = { ...config.metadataFetchPolicy };
  }
  if (config.allowedOrigins !== undefined) {
    const allowed = new Set(config.allowedOrigins);
    options.isMetadataDocumentUrlAllowed = (url: string): boolean => {
      try {
        return allowed.has(new URL(url).origin);
      } catch {
        return false;
      }
    };
  }
  if (config.allowCrossOriginJwks === true) {
    const allowed = new Set(config.crossOriginJwksOrigins ?? []);
    options.isCrossOriginJwksUriAllowed = (input: { clientId: string; jwksUri: string }): boolean => {
      try {
        return allowed.has(new URL(input.jwksUri).origin);
      } catch {
        return false;
      }
    };
  }
  return options;
}

function referenceMcpPluginOptions(
  oauthConfig: ProfileOAuthProviderConfig | undefined,
  config: ProfileMcpConfig,
): Record<string, unknown> {
  const base = oauthConfig
    ? referenceOAuthProviderPluginOptions(oauthConfig)
    : { loginPage: "/login", consentPage: "/consent" };
  return {
    ...base,
    resource: config.resource,
    ...(config.refreshTokenReuseInterval !== undefined
      ? { refreshTokenReuseInterval: config.refreshTokenReuseInterval }
      : {}),
  };
}

async function loadReferenceOAuthDeviceAuthorizationFactory(
  _cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceDeviceAuthorizationFactory> {
  const cloneRoot = await pinnedCloneRoot();
  const entry = resolve(cloneRoot, "packages/oauth-provider/dist/index.mjs");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    oauthDeviceAuthorization?: ReferenceDeviceAuthorizationFactory;
    default?: unknown;
  };
  const factory = loaded.oauthDeviceAuthorization;
  if (typeof factory !== "function") {
    throw new Error("Reference oauthDeviceAuthorization plugin is unavailable");
  }
  return factory;
}

function referenceOAuthProviderSchemaOption(
  config: ProfileOAuthProviderConfig,
): Record<string, unknown> | undefined {
  if (!config.schema) return undefined;
  const out: Record<string, unknown> = {};
  for (const model of [
    "oauthClient",
    "oauthConsent",
    "oauthClientAssertion",
    "oauthRefreshToken",
    "oauthAccessToken",
    "oauthResource",
    "oauthClientResource",
  ] as const) {
    const schema = config.schema[model];
    if (!schema) continue;
    out[model] = {
      ...(schema.modelName !== undefined ? { modelName: schema.modelName } : {}),
      ...(schema.fields !== undefined ? { fields: schema.fields } : {}),
    };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

async function referenceSsoPluginOptions(
  config: ProfileSsoConfig,
): Promise<Record<string, unknown>> {
  const options: Record<string, unknown> = {};
  if (config.resolveUser?.mode === "scim_active_link") {
    const scimModule = await loadReferenceScimModule();
    const connectionId = config.resolveUser.scimConnectionId!;
    const rejectCode = config.resolveUser.rejectCode ?? "SCIM_USER_NOT_ACTIVE";
    const rejectMessage =
      config.resolveUser.rejectMessage ?? "This directory user is not active";
    options.resolveUser = async (
      input: Record<string, unknown>,
      context: { database: Record<string, unknown> },
    ) => {
      if (input.providerId !== connectionId) {
        return { action: "continue" };
      }
      const accountKey = isRecord(input.accountKey) ? input.accountKey : {};
      const accountId =
        typeof accountKey.accountId === "string" ? accountKey.accountId : "";
      const link = await scimModule.acquireActiveSCIMUserLink(
        { connectionId, externalId: accountId },
        { database: context.database },
      );
      return link
        ? { action: "link", userId: link.userId, profile: "preserve" }
        : { action: "reject", code: rejectCode, message: rejectMessage };
    };
  }
  if (config.domainVerification !== undefined) {
    options.domainVerification = { ...config.domainVerification };
  }
  for (const key of [
    "providersLimit",
    "disableImplicitSignUp",
    "trustEmailVerified",
    "defaultOverrideUserInfo",
    "provisionUserOnEveryLogin",
  ] as const) {
    if (config[key] !== undefined) options[key] = config[key];
  }
  if (config.organizationProvisioning !== undefined) {
    options.organizationProvisioning = { ...config.organizationProvisioning };
  }
  if (config.redirectURI !== undefined) options.redirectURI = config.redirectURI;
  if (config.saml !== undefined) {
    const saml: Record<string, unknown> = {};
    for (const key of [
      "enableSingleLogout",
      "allowIdpInitiated",
      "enableInResponseToValidation",
      "requestTTL",
      "logoutRequestTTL",
      "clockSkew",
      "requireTimestamps",
      "maxResponseSize",
      "maxMetadataSize",
      "wantLogoutRequestSigned",
      "wantLogoutResponseSigned",
      "idpInitiatedCallbackUrl",
    ] as const) {
      if (config.saml[key] !== undefined) saml[key] = config.saml[key];
    }
    if (config.saml.algorithms !== undefined) {
      saml.algorithms = {
        ...config.saml.algorithms,
        ...(config.saml.algorithms.allowedSignatureAlgorithms !== undefined
          ? {
              allowedSignatureAlgorithms: [
                ...config.saml.algorithms.allowedSignatureAlgorithms,
              ],
            }
          : {}),
        ...(config.saml.algorithms.allowedDigestAlgorithms !== undefined
          ? {
              allowedDigestAlgorithms: [
                ...config.saml.algorithms.allowedDigestAlgorithms,
              ],
            }
          : {}),
        ...(config.saml.algorithms.allowedKeyEncryptionAlgorithms !== undefined
          ? {
              allowedKeyEncryptionAlgorithms: [
                ...config.saml.algorithms.allowedKeyEncryptionAlgorithms,
              ],
            }
          : {}),
        ...(config.saml.algorithms.allowedDataEncryptionAlgorithms !== undefined
          ? {
              allowedDataEncryptionAlgorithms: [
                ...config.saml.algorithms.allowedDataEncryptionAlgorithms,
              ],
            }
          : {}),
      };
    }
    options.saml = saml;
  }
  if (config.defaultSSO !== undefined) {
    options.defaultSSO = config.defaultSSO.map((entry) => ({
      domain: entry.domain,
      providerId: entry.providerId,
      oidcConfig: { ...entry.oidcConfig },
    }));
  }
  if (config.schema?.ssoProvider !== undefined) {
    const schema = config.schema.ssoProvider;
    options.schema = {
      ssoProvider: {
        ...(schema.modelName !== undefined
          ? { modelName: schema.modelName }
          : {}),
        ...(schema.fields !== undefined ? { fields: { ...schema.fields } } : {}),
        ...(schema.additionalFields !== undefined
          ? { additionalFields: { ...schema.additionalFields } }
          : {}),
      },
    };
  }
  return options;
}

function referenceOAuthProviderPluginOptions(
  config: ProfileOAuthProviderConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {
    loginPage: config.loginPage,
    consentPage: config.consentPage,
  };
  if (config.scopes !== undefined) options.scopes = [...config.scopes];
  for (const key of [
    "requireOpenId",
    "allowDynamicClientRegistration",
    "allowUnauthenticatedClientRegistration",
    "allowPublicClientPrelogin",
    "disableJwtPlugin",
    "clientRegistrationRequirePKCE",
    "allowClientKeyRotation",
  ] as const) {
    if (config[key] !== undefined) options[key] = config[key];
  }
  if (config.grantTypes !== undefined) options.grantTypes = [...config.grantTypes];
  if (config.allowInsecureRedirectOrigins !== undefined) {
    const origins = new Set(config.allowInsecureRedirectOrigins);
    options.allowInsecureRedirectUri = (url: URL) => origins.has(url.origin);
  }
  if (config.validateRedirectOrigins !== undefined) {
    const origins = new Set(config.validateRedirectOrigins);
    options.validateRedirectUri = (
      uri: string,
      _registeredUris: readonly string[],
      defaultResult: boolean,
    ): boolean => {
      if (defaultResult) return true;
      if (uri.includes("#")) return false;
      try {
        const parsed = new URL(uri);
        return (
          parsed.protocol === "https:" &&
          parsed.username === "" &&
          parsed.password === "" &&
          parsed.search === "" &&
          parsed.hash === "" &&
          origins.has(parsed.origin)
        );
      } catch {
        return false;
      }
    };
  }
  if (config.pairwiseSecret !== undefined) {
    options.pairwiseSecret = config.pairwiseSecret;
  }
  if (config.clientRegistrationDefaultScopes !== undefined) {
    options.clientRegistrationDefaultScopes = [
      ...config.clientRegistrationDefaultScopes,
    ];
  }
  if (config.clientRegistrationAllowedScopes !== undefined) {
    options.clientRegistrationAllowedScopes = [
      ...config.clientRegistrationAllowedScopes,
    ];
  }
  if (config.clientRegistrationDefaultApplicationType !== undefined) {
    options.clientRegistrationDefaultApplicationType =
      config.clientRegistrationDefaultApplicationType;
  }
  if (config.clientRegistrationClientSecretExpiration !== undefined) {
    options.clientRegistrationClientSecretExpiration =
      config.clientRegistrationClientSecretExpiration;
  }
  if (config.prefixClientSecret !== undefined) {
    options.prefix = { clientSecret: config.prefixClientSecret };
  }
  if (
    config.prefixOpaqueAccessToken !== undefined ||
    config.prefixRefreshToken !== undefined
  ) {
    options.prefix = {
      ...(isRecord(options.prefix) ? options.prefix : {}),
      ...(config.prefixOpaqueAccessToken !== undefined
        ? { opaqueAccessToken: config.prefixOpaqueAccessToken }
        : {}),
      ...(config.prefixRefreshToken !== undefined
        ? { refreshToken: config.prefixRefreshToken }
        : {}),
    };
  }
  if (config.storeClientSecret !== undefined) {
    options.storeClientSecret = config.storeClientSecret;
  }
  const advertised: Record<string, unknown> = {};
  if (config.advertisedScopesSupported !== undefined) {
    advertised.scopes_supported = [...config.advertisedScopesSupported];
  }
  if (config.advertisedClaimsSupported !== undefined) {
    advertised.claims_supported = [...config.advertisedClaimsSupported];
  }
  if (config.advertisedTokenEndpointAuthMethodsSupported !== undefined) {
    advertised.token_endpoint_auth_methods_supported = [
      ...config.advertisedTokenEndpointAuthMethodsSupported,
    ];
  }
  if (Object.keys(advertised).length > 0) options.advertisedMetadata = advertised;
  if (config.clientReferenceMode === "static") {
    const value = config.clientReferenceValue!;
    options.clientReference = () => value;
  } else if (config.clientReferenceMode === "active_organization") {
    options.clientReference = ({ session }: { session?: Record<string, unknown> }) => {
      const active = session?.activeOrganizationId;
      return typeof active === "string" && active.length > 0 ? active : undefined;
    };
  }
  if (config.clientPrivileges !== undefined) {
    const privileges = config.clientPrivileges;
    if (privileges.enabled) {
      const emails = privileges.allowedEmails ?? [];
      const roles = privileges.allowedRoles ?? [];
      const configureAllowed =
        privileges.configureClientCredentialsScopes !== false;
      options.clientPrivileges = ({
        user,
        action,
      }: {
        user?: Record<string, unknown>;
        action: string;
      }): boolean => {
        if (
          action === "configure-client-credentials-scopes" &&
          !configureAllowed
        ) {
          return false;
        }
        const email = typeof user?.email === "string" ? user.email : "";
        if (emails.length > 0 && !emails.includes(email)) return false;
        if (roles.length > 0) {
          const role = typeof user?.role === "string" ? user.role : "";
          if (!roles.includes(role)) return false;
        }
        return true;
      };
    }
  }
  if (config.resources !== undefined) {
    options.resources = config.resources.map((entry) =>
      typeof entry === "string"
        ? entry
        : {
            ...entry,
            ...(entry.allowedScopes !== undefined
              ? { allowedScopes: [...entry.allowedScopes] }
              : {}),
            ...(entry.customClaims !== undefined
              ? { customClaims: { ...entry.customClaims } }
              : {}),
            ...(entry.metadata !== undefined
              ? { metadata: { ...entry.metadata } }
              : {}),
          },
    );
  }
  if (config.resourceSeedMode !== undefined) {
    options.resourceSeedMode = config.resourceSeedMode;
  }
  if (config.resourceSeedScope !== undefined) {
    options.resourceSeedScope = config.resourceSeedScope;
  }
  if (config.enforcePerClientResources !== undefined) {
    options.enforcePerClientResources = config.enforcePerClientResources;
  }
  if (config.clientRegistrationDefaultResources !== undefined) {
    options.clientRegistrationDefaultResources = [
      ...config.clientRegistrationDefaultResources,
    ];
  }
  if (config.clientRegistrationAllowedResources !== undefined) {
    options.clientRegistrationAllowedResources = [
      ...config.clientRegistrationAllowedResources,
    ];
  }
  if (
    config.identifierValidatorAllowedPrefixes !== undefined ||
    config.identifierValidatorDeniedPrefixes !== undefined
  ) {
    const allowed = config.identifierValidatorAllowedPrefixes ?? [];
    const denied = config.identifierValidatorDeniedPrefixes ?? [];
    options.identifierValidator = (identifier: string): boolean => {
      if (allowed.length > 0 && !allowed.some((prefix) => identifier.startsWith(prefix))) {
        return false;
      }
      if (denied.some((prefix) => identifier.startsWith(prefix))) {
        return false;
      }
      return true;
    };
  }
  if (config.resourcePrivileges !== undefined) {
    const privileges = config.resourcePrivileges;
    if (privileges.enabled) {
      const emails = privileges.allowedEmails ?? [];
      const roles = privileges.allowedRoles ?? [];
      const actions = privileges.actions ?? [];
      options.resourcePrivileges = ({
        user,
        action,
      }: {
        user?: Record<string, unknown>;
        action: string;
      }): boolean => {
        if (actions.length > 0 && !actions.includes(action)) return false;
        const email = typeof user?.email === "string" ? user.email : "";
        if (emails.length > 0 && !emails.includes(email)) return false;
        if (roles.length > 0) {
          const role = typeof user?.role === "string" ? user.role : "";
          if (!roles.includes(role)) return false;
        }
        return true;
      };
    }
  }
  if (config.trustedClientIds !== undefined && config.trustedClientIds.length > 0) {
    options.cachedTrustedClients = new Set(config.trustedClientIds);
  }
  if (config.assertionMaxLifetime !== undefined) {
    options.assertionMaxLifetime = config.assertionMaxLifetime;
  }
  if (config.assertionClockTolerance !== undefined) {
    options.assertionClockTolerance = config.assertionClockTolerance;
  }
  if (config.codeExpiresIn !== undefined) options.codeExpiresIn = config.codeExpiresIn;
  if (config.accessTokenExpiresIn !== undefined) {
    options.accessTokenExpiresIn = config.accessTokenExpiresIn;
  }
  if (config.m2mAccessTokenExpiresIn !== undefined) {
    options.m2mAccessTokenExpiresIn = config.m2mAccessTokenExpiresIn;
  }
  if (config.idTokenExpiresIn !== undefined) {
    options.idTokenExpiresIn = config.idTokenExpiresIn;
  }
  if (config.refreshTokenExpiresIn !== undefined) {
    options.refreshTokenExpiresIn = config.refreshTokenExpiresIn;
  }
  if (config.refreshTokenReuseInterval !== undefined) {
    options.refreshTokenReuseInterval = config.refreshTokenReuseInterval;
  }
  if (
    config.dpopProofMaxAgeSeconds !== undefined ||
    config.dpopSigningAlgorithms !== undefined
  ) {
    options.dpop = {
      ...(config.dpopProofMaxAgeSeconds !== undefined
        ? { proofMaxAgeSeconds: config.dpopProofMaxAgeSeconds }
        : {}),
      ...(config.dpopSigningAlgorithms !== undefined
        ? { signingAlgorithms: [...config.dpopSigningAlgorithms] }
        : {}),
    };
  }
  if (config.signup !== undefined) {
    const signup = config.signup;
    options.signup = {
      ...(signup.page !== undefined ? { page: signup.page } : {}),
      ...(signup.shouldRedirect !== undefined
        ? {
            shouldRedirect: () =>
              signup.shouldRedirect
                ? (signup.redirectPage ?? true)
                : false,
          }
        : {}),
    };
  }
  if (config.selectAccount !== undefined) {
    const selectAccount = config.selectAccount;
    options.selectAccount = {
      ...(selectAccount.page !== undefined ? { page: selectAccount.page } : {}),
      shouldRedirect: () => selectAccount.shouldRedirect === true,
    };
  }
  if (config.postLogin !== undefined) {
    const postLogin = config.postLogin;
    options.postLogin = {
      page: postLogin.page,
      shouldRedirect: ({
        session,
      }: {
        session?: Record<string, unknown>;
      }): boolean => {
        if (postLogin.shouldRedirect === true) return true;
        if (postLogin.shouldRedirect === false) return false;
        if (postLogin.shouldRedirect === "when_no_active_organization") {
          const active = session?.activeOrganizationId;
          return typeof active !== "string" || active.length === 0;
        }
        return false;
      },
      consentReferenceId: ({
        session,
      }: {
        session?: Record<string, unknown>;
      }): string | undefined => {
        if (postLogin.consentReferenceId !== "active_organization") {
          return undefined;
        }
        const active = session?.activeOrganizationId;
        return typeof active === "string" && active.length > 0 ? active : undefined;
      },
    };
  }
  if (config.initialAccessTokens !== undefined) {
    const tokens = config.initialAccessTokens;
    options.validateInitialAccessToken = ({
      initialAccessToken,
    }: {
      initialAccessToken: string;
    }): { referenceId?: string } | false => {
      const found = tokens.find((entry) => entry.token === initialAccessToken);
      if (!found) return false;
      return found.referenceId !== undefined
        ? { referenceId: found.referenceId }
        : {};
    };
  }
  const schema = referenceOAuthProviderSchemaOption(config);
  if (schema !== undefined) options.schema = schema;
  return options;
}

function referenceJwtSchemaOption(
  config: ProfileJwtConfig,
): Record<string, unknown> | undefined {
  const schema = config.schema?.jwks;
  if (!schema) return undefined;
  return {
    jwks: {
      ...(schema.modelName !== undefined ? { modelName: schema.modelName } : {}),
      ...(schema.fields !== undefined ? { fields: schema.fields } : {}),
    },
  };
}

function referenceJwtPluginOptions(
  config: ProfileJwtConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.sessionCookieCache !== undefined) {
    options.sessionCookieCache = config.sessionCookieCache;
  }
  if (config.disableSettingJwtHeader !== undefined) {
    options.disableSettingJwtHeader = config.disableSettingJwtHeader;
  }
  if (config.jwks !== undefined) {
    const jwks: Record<string, unknown> = {};
    if (config.jwks.remoteUrl !== undefined) jwks.remoteUrl = config.jwks.remoteUrl;
    if (config.jwks.keyPairConfig !== undefined) {
      jwks.keyPairConfig = { ...config.jwks.keyPairConfig };
    }
    if (config.jwks.keyPairConfigs !== undefined) {
      jwks.keyPairConfigs = config.jwks.keyPairConfigs.map((entry) => ({
        ...entry,
      }));
    }
    if (config.jwks.disablePrivateKeyEncryption !== undefined) {
      jwks.disablePrivateKeyEncryption =
        config.jwks.disablePrivateKeyEncryption;
    }
    if (config.jwks.rotationInterval !== undefined) {
      jwks.rotationInterval = config.jwks.rotationInterval;
    }
    if (config.jwks.gracePeriod !== undefined) {
      jwks.gracePeriod = config.jwks.gracePeriod;
    }
    if (config.jwks.jwksPath !== undefined) jwks.jwksPath = config.jwks.jwksPath;
    options.jwks = jwks;
  }
  if (config.jwt !== undefined) {
    const jwtOptions: Record<string, unknown> = {};
    if (config.jwt.issuer !== undefined) jwtOptions.issuer = config.jwt.issuer;
    if (config.jwt.audience !== undefined) {
      jwtOptions.audience = Array.isArray(config.jwt.audience)
        ? [...config.jwt.audience]
        : config.jwt.audience;
    }
    if (config.jwt.expirationTime !== undefined) {
      jwtOptions.expirationTime = config.jwt.expirationTime;
    }
    if (config.jwt.definePayload !== undefined) {
      const claims = JSON.parse(
        JSON.stringify(config.jwt.definePayload),
      ) as Record<string, unknown>;
      jwtOptions.definePayload = async () => {
        return JSON.parse(JSON.stringify(claims)) as Record<string, unknown>;
      };
    }
    if (config.jwt.subject !== undefined) {
      const selector = config.jwt.subject;
      jwtOptions.getSubject = async (data: unknown): Promise<string> => {
        const sessionData = isRecord(data) ? data : {};
        const user = isRecord(sessionData.user) ? sessionData.user : {};
        const session = isRecord(sessionData.session) ? sessionData.session : {};
        if (selector === "user.id") return String(user.id ?? "");
        if (selector === "user.email") return String(user.email ?? "");
        if (selector === "user.name") return String(user.name ?? "");
        if (selector === "session.token") return String(session.token ?? "");
        if (selector === "session.id") return String(session.id ?? "");
        if (selector === "session.userId") return String(session.userId ?? "");
        return String(user.id ?? "");
      };
    }
    options.jwt = jwtOptions;
  }
  const schema = referenceJwtSchemaOption(config);
  if (schema !== undefined) options.schema = schema;
  return options;
}

type ReferenceCaptchaFactory = (
  options: Record<string, unknown>,
) => unknown;

async function loadReferenceCaptchaFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceCaptchaFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/captcha");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    captcha?: ReferenceCaptchaFactory;
    default?: unknown;
  };
  const factory =
    loaded.captcha ??
    (isRecord(loaded.default) &&
    typeof loaded.default.captcha === "function"
      ? (loaded.default.captcha as ReferenceCaptchaFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference captcha plugin is unavailable");
  }
  return factory;
}

type ReferenceHaveIBeenPwnedFactory = (
  options?: Record<string, unknown>,
) => unknown;

type ReferenceHaveIBeenPwnedModule = {
  factory: ReferenceHaveIBeenPwnedFactory;
  isPasswordCompromised: (password: string) => Promise<boolean>;
};

async function loadReferenceHaveIBeenPwnedModule(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceHaveIBeenPwnedModule> {
  const entry = cloneRequire.resolve("better-auth/plugins/haveibeenpwned");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    haveIBeenPwned?: ReferenceHaveIBeenPwnedFactory;
    isPasswordCompromised?: (password: string) => Promise<boolean>;
    default?: unknown;
  };
  const factory =
    loaded.haveIBeenPwned ??
    (isRecord(loaded.default) &&
    typeof loaded.default.haveIBeenPwned === "function"
      ? (loaded.default.haveIBeenPwned as ReferenceHaveIBeenPwnedFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference have-i-been-pwned plugin is unavailable");
  }
  if (typeof loaded.isPasswordCompromised !== "function") {
    throw new Error("Reference isPasswordCompromised is unavailable");
  }
  return {
    factory,
    isPasswordCompromised: loaded.isPasswordCompromised,
  };
}

type ReferenceMultiSessionFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceMultiSessionFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceMultiSessionFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/multi-session");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    multiSession?: ReferenceMultiSessionFactory;
    default?: unknown;
  };
  const factory =
    loaded.multiSession ??
    (isRecord(loaded.default) &&
    typeof loaded.default.multiSession === "function"
      ? (loaded.default.multiSession as ReferenceMultiSessionFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference multi-session plugin is unavailable");
  }
  return factory;
}

type ReferenceLastLoginMethodFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceLastLoginMethodFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceLastLoginMethodFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    lastLoginMethod?: ReferenceLastLoginMethodFactory;
    default?: unknown;
  };
  const factory =
    loaded.lastLoginMethod ??
    (isRecord(loaded.default) &&
    typeof loaded.default.lastLoginMethod === "function"
      ? (loaded.default.lastLoginMethod as ReferenceLastLoginMethodFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference last-login-method plugin is unavailable");
  }
  return factory;
}

type ReferenceCustomSessionFactory = (
  fn: (session: unknown, ctx: unknown) => Promise<unknown> | unknown,
  options?: Record<string, unknown>,
  pluginOptions?: Record<string, unknown>,
) => unknown;

async function loadReferenceCustomSessionFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceCustomSessionFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/custom-session");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    customSession?: ReferenceCustomSessionFactory;
    default?: unknown;
  };
  const factory =
    loaded.customSession ??
    (isRecord(loaded.default) &&
    typeof loaded.default.customSession === "function"
      ? (loaded.default.customSession as ReferenceCustomSessionFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference custom-session plugin is unavailable");
  }
  return factory;
}

function referenceMultiSessionPluginOptions(
  config: ProfileMultiSessionConfig,
): Record<string, unknown> {
  return { maximumSessions: config.maximumSessions };
}

function referenceLastLoginMethodPluginOptions(
  config: ProfileLastLoginMethodConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {
    cookieName: config.cookieName,
    maxAge: config.maxAge,
    storeInDatabase: config.storeInDatabase,
  };
  if (config.schema !== undefined) options.schema = config.schema;
  if (config.customResolveMethod.length > 0) {
    options.customResolveMethod = (ctx: unknown): string | null => {
      const path =
        isRecord(ctx) && typeof ctx.path === "string" ? ctx.path : "";
      for (const rule of config.customResolveMethod) {
        const matched =
          rule.match === "exact"
            ? path === rule.value
            : rule.match === "prefix"
              ? path.startsWith(rule.value)
              : path.includes(rule.value);
        if (matched) return rule.method;
      }
      return null;
    };
  }
  const policy = config.beforeStoreCookie;
  if (policy.mode !== "allow") {
    options.beforeStoreCookie = (_ctx: unknown, method: string): boolean => {
      if (policy.mode === "deny") return false;
      if (policy.mode === "fail") {
        throw new Error("last-login-method cookie policy failed");
      }
      if (policy.mode === "allow_methods") {
        return policy.methods.includes(method);
      }
      return !policy.methods.includes(method);
    };
  }
  return options;
}

const REFERENCE_PUBLIC_USER_KEYS = [
  "name",
  "email",
  "emailVerified",
  "image",
  "createdAt",
  "updatedAt",
  "id",
];
const REFERENCE_PUBLIC_SESSION_KEYS = [
  "expiresAt",
  "token",
  "createdAt",
  "updatedAt",
  "ipAddress",
  "userAgent",
  "userId",
  "id",
];

function referenceAdditionalFieldSpecs(
  profile: ReferenceProfile,
  model: "user" | "session",
): Record<string, Record<string, unknown>> {
  const options = profile.options as Record<string, unknown>;
  const modelOptions = isRecord(options[model]) ? options[model] : {};
  const raw = modelOptions.additionalFields;
  if (!isRecord(raw)) return {};
  const out: Record<string, Record<string, unknown>> = {};
  for (const [name, spec] of Object.entries(raw)) {
    if (isRecord(spec)) out[name] = spec;
  }
  return out;
}

function referencePublicProjection(
  profile: ReferenceProfile,
  model: "user" | "session",
  value: unknown,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!isRecord(value)) return out;
  const coreKeys =
    model === "user"
      ? REFERENCE_PUBLIC_USER_KEYS
      : REFERENCE_PUBLIC_SESSION_KEYS;
  for (const key of coreKeys) {
    if (key in value && value[key] !== undefined) out[key] = value[key];
  }
  const specs = referenceAdditionalFieldSpecs(profile, model);
  for (const [name, spec] of Object.entries(specs)) {
    if (spec.returned === false) continue;
    if (name in value && value[name] !== undefined) out[name] = value[name];
  }
  return out;
}

function referenceCustomSessionProject(
  profile: ReferenceProfile,
  payload: unknown,
): Record<string, unknown> {
  const config = profile.customSession;
  if (!config) return {};
  const source = isRecord(payload) ? payload : {};
  const user = referencePublicProjection(profile, "user", source.user);
  const session = referencePublicProjection(
    profile,
    "session",
    source.session,
  );
  const out: Record<string, unknown> = {};
  if (config.includeUser) out.user = user;
  if (config.includeSession) out.session = session;
  for (const field of config.fields) {
    const dot = field.source.indexOf(".");
    const scope = field.source.slice(0, dot);
    const key = field.source.slice(dot + 1);
    const container = scope === "user" ? user : session;
    out[field.name] =
      key in container && container[key] !== undefined
        ? container[key]
        : null;
  }
  if (typeof source.needsRefresh === "boolean") {
    out.needsRefresh = source.needsRefresh;
  }
  return out;
}

function referenceCustomSessionPlugin(
  factory: ReferenceCustomSessionFactory,
  profile: ReferenceProfile,
  options: Record<string, unknown>,
  config: ProfileCustomSessionConfig,
): unknown {
  return factory(
    async (session: unknown) => referenceCustomSessionProject(profile, session),
    options,
    {
      shouldMutateListDeviceSessionsEndpoint:
        config.shouldMutateListDeviceSessionsEndpoint,
    },
  );
}

function referenceRandomLetters(length: number): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const maxValid = Math.floor(256 / alphabet.length) * alphabet.length;
  let out = "";
  while (out.length < length) {
    for (const byte of randomBytes(64)) {
      if (byte >= maxValid) continue;
      out += alphabet[byte % alphabet.length];
      if (out.length >= length) break;
    }
  }
  return out;
}

function referenceMagicLinkPluginOptions(
  config: ProfileMagicLinkConfig,
  profile?: ReferenceProfile,
  emitEffect?: (effect: Record<string, unknown>) => void,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.expiresIn !== undefined) options.expiresIn = config.expiresIn;
  if (config.allowedAttempts !== undefined) {
    options.allowedAttempts = config.allowedAttempts;
  }
  if (config.disableSignUp !== undefined) {
    options.disableSignUp = config.disableSignUp;
  }
  if (config.rateLimit !== undefined) {
    options.rateLimit = { ...config.rateLimit };
  }
  if (config.generateToken !== undefined && config.generateToken.kind !== "default") {
    const generator = config.generateToken;
    const value = generator.value ?? "";
    if (generator.kind === "fixed") {
      options.generateToken = () => value;
    } else if (generator.kind === "suffix") {
      options.generateToken = () => `${referenceRandomLetters(32)}${value}`;
    } else {
      options.generateToken = () => `${value}${referenceRandomLetters(32)}`;
    }
  }
  if (config.storeToken !== undefined) {
    if (config.storeToken === "custom_hash") {
      options.storeToken = {
        type: "custom-hasher",
        hash: async (token: string) =>
          createHash("sha256").update(token).digest("hex"),
      };
    } else {
      options.storeToken = config.storeToken;
    }
  }
  const send = config.sendMagicLink;
  if (send !== undefined) {
    options.sendMagicLink = async (data: unknown): Promise<void> => {
      const payload = isRecord(data) ? data : {};
      const email = typeof payload.email === "string" ? payload.email : "";
      const url = typeof payload.url === "string" ? payload.url : "";
      const token = typeof payload.token === "string" ? payload.token : "";
      const metadata = payload.metadata;
      const variables: Record<string, string> = {
        name: email,
        email,
        url,
        link: url,
        token,
        metadata:
          metadata === undefined ? "" : JSON.stringify(metadata),
      };
      if (profile?.delivery !== undefined) {
        await deliverProfileMessage(
          profile,
          {
            channel: "email",
            recipient: email,
            template: send.template,
            variables,
          },
          process.env,
        );
      }
      if (send.effect !== undefined && emitEffect !== undefined) {
        const data: Record<string, unknown> = {
          template: send.template,
          token,
          email,
        };
        if (metadata !== undefined) data.metadata = metadata;
        emitEffect({
          kind: "delivery",
          name: send.effect,
          channel: "email",
          target: email,
          url,
          data,
        });
      }
    };
  }
  return options;
}

type ReferencePhoneNumberFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferencePhoneNumberFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferencePhoneNumberFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/phone-number");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    phoneNumber?: ReferencePhoneNumberFactory;
    default?: unknown;
  };
  const factory =
    loaded.phoneNumber ??
    (isRecord(loaded.default) &&
    typeof loaded.default.phoneNumber === "function"
      ? (loaded.default.phoneNumber as ReferencePhoneNumberFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference phone-number plugin is unavailable");
  }
  return factory;
}

function referenceRandomDigits(length: number): string {
  let out = "";
  const bytes = randomBytes(Math.max(length * 2, 8));
  let index = 0;
  while (out.length < length && index < bytes.length) {
    const value = bytes[index++]!;
    if (value < 250) out += String(value % 10);
  }
  while (out.length < length) {
    out += String(randomBytes(1)[0]! % 10);
  }
  return out;
}

async function referenceDeliverOtp(
  profile: ReferenceProfile | undefined,
  channel: "email" | "sms",
  recipient: string,
  template: string,
  variables: Record<string, string>,
  effectName: string | undefined,
  emitEffect: ((effect: Record<string, unknown>) => void) | undefined,
): Promise<void> {
  if (profile?.delivery !== undefined) {
    await deliverProfileMessage(
      profile,
      { channel, recipient, template, variables },
      process.env,
    );
  }
  if (effectName !== undefined && emitEffect !== undefined) {
    emitEffect({
      kind: "delivery",
      name: effectName,
      channel,
      target: recipient,
      url: "",
      data: { template },
    });
  }
}

function referenceEmailOtpPluginOptions(
  config: ProfileEmailOtpConfig,
  profile?: ReferenceProfile,
  emitEffect?: (effect: Record<string, unknown>) => void,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.otpLength !== undefined) options.otpLength = config.otpLength;
  if (config.expiresIn !== undefined) options.expiresIn = config.expiresIn;
  if (config.sendVerificationOnSignUp !== undefined) {
    options.sendVerificationOnSignUp = config.sendVerificationOnSignUp;
  }
  if (config.disableSignUp !== undefined) {
    options.disableSignUp = config.disableSignUp;
  }
  if (config.allowedAttempts !== undefined) {
    options.allowedAttempts = config.allowedAttempts;
  }
  if (config.resendStrategy !== undefined) {
    options.resendStrategy = config.resendStrategy;
  }
  if (config.changeEmail !== undefined) {
    options.changeEmail = { ...config.changeEmail };
  }
  if (config.overrideDefaultEmailVerification !== undefined) {
    options.overrideDefaultEmailVerification =
      config.overrideDefaultEmailVerification;
  }
  if (config.rateLimit !== undefined) {
    options.rateLimit = { ...config.rateLimit };
  }
  if (config.generateOTP !== undefined && config.generateOTP.kind !== "default") {
    const generator = config.generateOTP;
    const value = generator.value ?? "";
    const length = config.otpLength ?? 6;
    if (generator.kind === "fixed") {
      options.generateOTP = () => value;
    } else if (generator.kind === "suffix") {
      options.generateOTP = () => {
        const remaining = Math.max(0, length - value.length);
        return `${referenceRandomDigits(remaining)}${value}`;
      };
    } else {
      options.generateOTP = () => {
        const remaining = Math.max(0, length - value.length);
        return `${value}${referenceRandomDigits(remaining)}`;
      };
    }
  }
  if (config.storeOTP !== undefined) {
    if (config.storeOTP === "custom_hash") {
      options.storeOTP = {
        hash: async (otp: string) =>
          createHash("sha256").update(otp).digest("hex"),
      };
    } else if (config.storeOTP === "custom_encrypt") {
      options.storeOTP = {
        encrypt: async (otp: string) =>
          `custom:${Buffer.from(otp, "utf8").toString("base64url")}`,
        decrypt: async (stored: string) => {
          if (!stored.startsWith("custom:")) {
            throw new Error("invalid custom encrypted OTP");
          }
          return Buffer.from(stored.slice("custom:".length), "base64url").toString(
            "utf8",
          );
        },
      };
    } else {
      options.storeOTP = config.storeOTP;
    }
  }
  const send = config.sendVerificationOTP;
  if (send !== undefined) {
    options.sendVerificationOTP = async (data: unknown): Promise<void> => {
      const payload = isRecord(data) ? data : {};
      const email = typeof payload.email === "string" ? payload.email : "";
      const otp = typeof payload.otp === "string" ? payload.otp : "";
      const type = typeof payload.type === "string" ? payload.type : "";
      await referenceDeliverOtp(
        profile,
        "email",
        email,
        send.template,
        {
          name: email,
          email,
          otp,
          token: otp,
          type,
          link: "",
          url: "",
        },
        send.effect,
        emitEffect,
      );
    };
  }
  return options;
}

function referencePhoneNumberPluginOptions(
  config: ProfilePhoneNumberConfig,
  profile?: ReferenceProfile,
  emitEffect?: (effect: Record<string, unknown>) => void,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.otpLength !== undefined) options.otpLength = config.otpLength;
  if (config.expiresIn !== undefined) options.expiresIn = config.expiresIn;
  if (config.allowedAttempts !== undefined) {
    options.allowedAttempts = config.allowedAttempts;
  }
  if (config.requireVerification !== undefined) {
    options.requireVerification = config.requireVerification;
  }
  if (config.schema !== undefined) options.schema = config.schema;
  if (config.sendOTP !== undefined) {
    const send = config.sendOTP;
    options.sendOTP = async (data: unknown): Promise<void> => {
      const payload = isRecord(data) ? data : {};
      const phoneNumber =
        typeof payload.phoneNumber === "string" ? payload.phoneNumber : "";
      const code = typeof payload.code === "string" ? payload.code : "";
      await referenceDeliverOtp(
        profile,
        "sms",
        phoneNumber,
        send.template,
        {
          name: phoneNumber,
          phoneNumber,
          code,
          otp: code,
          token: code,
          link: "",
          url: "",
        },
        send.effect,
        emitEffect,
      );
    };
  }
  if (config.sendPasswordResetOTP !== undefined) {
    const send = config.sendPasswordResetOTP;
    options.sendPasswordResetOTP = async (data: unknown): Promise<void> => {
      const payload = isRecord(data) ? data : {};
      const phoneNumber =
        typeof payload.phoneNumber === "string" ? payload.phoneNumber : "";
      const code = typeof payload.code === "string" ? payload.code : "";
      await referenceDeliverOtp(
        profile,
        "sms",
        phoneNumber,
        send.template,
        {
          name: phoneNumber,
          phoneNumber,
          code,
          otp: code,
          token: code,
          link: "",
          url: "",
        },
        send.effect,
        emitEffect,
      );
    };
  }
  if (config.verifyOTP !== undefined && config.verifyOTP.kind !== "default") {
    const mode = config.verifyOTP;
    const value = mode.value ?? "";
    options.verifyOTP = async (data: unknown): Promise<boolean> => {
      const payload = isRecord(data) ? data : {};
      const code = typeof payload.code === "string" ? payload.code : "";
      return mode.kind === "fixed" ? code === value : code.startsWith(value);
    };
  }
  if (config.phoneNumberValidator !== undefined) {
    const validator = config.phoneNumberValidator;
    const value = validator.value ?? "";
    const checks: Record<
      string,
      ((phone: string) => boolean) | undefined
    > = {
      any: undefined,
      prefix: (phone) => phone.startsWith(value),
      suffix: (phone) => phone.endsWith(value),
      exact: (phone) => phone === value,
      chars: (phone) =>
        phone.length > 0 &&
        Array.from(phone).every((ch) => value.includes(ch)),
      e164: (phone) => /^\+[0-9]{1,15}$/.test(phone),
      digits: (phone) => /^[0-9]+$/.test(phone),
      regex: (phone) => new RegExp(value).test(phone),
    };
    const check = checks[validator.kind];
    if (check !== undefined) options.phoneNumberValidator = check;
  }
  if (config.signUpOnVerification !== undefined) {
    const signUp = config.signUpOnVerification;
    const generate = (
      generator: { kind: string; value?: string },
      phoneNumber: string,
    ): string => {
      const value = generator.value ?? "";
      if (generator.kind === "fixed") return value;
      if (generator.kind === "suffix") return `${phoneNumber}${value}`;
      return `${value}${phoneNumber}`;
    };
    options.signUpOnVerification = {
      getTempEmail: (phoneNumber: string) =>
        generate(signUp.getTempEmail, phoneNumber),
      ...(signUp.getTempName !== undefined
        ? {
            getTempName: (phoneNumber: string) =>
              signUp.getTempName!.kind === "default"
                ? phoneNumber
                : generate(signUp.getTempName!, phoneNumber),
          }
        : {}),
    };
  }
  if (config.callbackOnVerification !== undefined) {
    const effectName = config.callbackOnVerification;
    options.callbackOnVerification = async (data: unknown): Promise<void> => {
      const payload = isRecord(data) ? data : {};
      if (emitEffect !== undefined) {
        emitEffect({
          kind: "hook",
          name: effectName,
          data: {
            phoneNumber: payload.phoneNumber,
            user: payload.user,
          },
        });
      }
    };
  }
  return options;
}

async function loadReferenceOrganizationFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceOrganizationFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/organization");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    organization?: ReferenceOrganizationFactory;
    default?: unknown;
  };
  const factory =
    loaded.organization ??
    (isRecord(loaded.default) &&
    typeof loaded.default.organization === "function"
      ? (loaded.default.organization as ReferenceOrganizationFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference organization plugin is unavailable");
  }
  return factory;
}

type ReferenceAdminFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceAdminFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceAdminFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/admin");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    admin?: ReferenceAdminFactory;
    default?: unknown;
  };
  const factory =
    loaded.admin ??
    (isRecord(loaded.default) && typeof loaded.default.admin === "function"
      ? (loaded.default.admin as ReferenceAdminFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference admin plugin is unavailable");
  }
  return factory;
}

const ADMIN_DEFAULT_STATEMENTS: Record<string, string[]> = {
  user: [
    "create",
    "list",
    "set-role",
    "ban",
    "impersonate",
    "impersonate-admins",
    "delete",
    "set-password",
    "set-email",
    "set-phone",
    "get",
    "update",
  ],
  session: ["list", "revoke", "delete"],
};

async function referenceAdminPluginOptions(
  config: ProfileAdminConfig,
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<Record<string, unknown>> {
  const options: Record<string, unknown> = {};
  if (config.defaultRole !== undefined) options.defaultRole = config.defaultRole;
  if (config.adminRoles !== undefined) options.adminRoles = config.adminRoles;
  if (config.defaultBanReason !== undefined) {
    options.defaultBanReason = config.defaultBanReason;
  }
  if (config.defaultBanExpiresIn !== undefined) {
    options.defaultBanExpiresIn = config.defaultBanExpiresIn;
  }
  if (config.impersonationSessionDuration !== undefined) {
    options.impersonationSessionDuration = config.impersonationSessionDuration;
  }
  if (config.bannedUserMessage !== undefined) {
    options.bannedUserMessage = config.bannedUserMessage;
  }
  if (config.allowImpersonatingAdmins !== undefined) {
    options.allowImpersonatingAdmins = config.allowImpersonatingAdmins;
  }
  if (config.adminUserIds !== undefined) {
    options.adminUserIds = config.adminUserIds;
  }
  if (config.schema !== undefined) options.schema = config.schema;
  if (config.statements !== undefined || config.roles !== undefined) {
    const access = await loadReferenceAccessModule(cloneRequire);
    const statements = config.statements ?? ADMIN_DEFAULT_STATEMENTS;
    const ac = access.createAccessControl(statements);
    options.ac = ac;
    if (config.roles !== undefined) {
      const roles: Record<string, unknown> = {};
      for (const [name, roleStatements] of Object.entries(config.roles)) {
        roles[name] = ac.newRole(roleStatements);
      }
      options.roles = roles;
    }
  }
  return options;
}

function referenceRandomAlnum(length: number): string {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  let out = "";
  while (out.length < length) {
    for (const byte of randomBytes(64)) {
      if (byte >= 248) continue;
      out += alphabet[byte % 62];
      if (out.length >= length) break;
    }
  }
  return out;
}

type ReferenceAnonymousFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceAnonymousFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceAnonymousFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/anonymous");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    anonymous?: ReferenceAnonymousFactory;
    default?: unknown;
  };
  const factory =
    loaded.anonymous ??
    (isRecord(loaded.default) &&
    typeof loaded.default.anonymous === "function"
      ? (loaded.default.anonymous as ReferenceAnonymousFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference anonymous plugin is unavailable");
  }
  return factory;
}

function referenceAnonymousPluginOptions(
  config: ProfileAnonymousConfig,
  emitEffect?: (effect: Record<string, unknown>) => void,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.emailDomainName !== undefined) {
    options.emailDomainName = config.emailDomainName;
  }
  if (config.disableDeleteAnonymousUser !== undefined) {
    options.disableDeleteAnonymousUser = config.disableDeleteAnonymousUser;
  }
  if (config.generateName !== undefined) {
    const generator = config.generateName;
    if (generator.kind === "fixed") {
      options.generateName = () => generator.value ?? "";
    } else if (generator.kind === "prefix") {
      options.generateName = () =>
        `${generator.value ?? ""}${referenceRandomAlnum(32)}`;
    }
  }
  if (config.generateRandomEmail !== undefined) {
    const generator = config.generateRandomEmail;
    if (generator.kind === "fixed") {
      options.generateRandomEmail = () => generator.value ?? "";
    } else if (generator.kind === "prefix") {
      options.generateRandomEmail = () =>
        `${generator.value ?? ""}${referenceRandomAlnum(32)}@${generator.domain ?? ""}`;
    }
  }
  if (config.onLinkAccount !== undefined && emitEffect !== undefined) {
    const effectName = config.onLinkAccount;
    options.onLinkAccount = async (data: unknown) => {
      const record = isRecord(data) ? data : {};
      const anonymousUser = isRecord(record.anonymousUser)
        ? record.anonymousUser
        : {};
      const newUser = isRecord(record.newUser) ? record.newUser : {};
      emitEffect({
        kind: "hook",
        name: effectName,
        data: {
          anonymousUser: {
            user: anonymousUser.user,
            session: anonymousUser.session,
          },
          newUser: {
            user: newUser.user,
            session: newUser.session,
          },
        },
      });
    };
  }
  if (config.schema !== undefined) options.schema = config.schema;
  return options;
}

type ReferenceUsernameFactory = (
  options?: Record<string, unknown>,
) => unknown;

async function loadReferenceUsernameFactory(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<ReferenceUsernameFactory> {
  const entry = cloneRequire.resolve("better-auth/plugins/username");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    username?: ReferenceUsernameFactory;
    default?: unknown;
  };
  const factory =
    loaded.username ??
    (isRecord(loaded.default) &&
    typeof loaded.default.username === "function"
      ? (loaded.default.username as ReferenceUsernameFactory)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference username plugin is unavailable");
  }
  return factory;
}

function referenceUsernameValidator(
  config: ProfileUsernameConfig["usernameValidator"],
  fallback: "default" | "none",
): ((value: string) => boolean) | undefined {
  if (config === undefined) return undefined;
  if (config.kind === "default") {
    return fallback === "default" ? undefined : () => true;
  }
  if (config.kind === "none") return () => true;
  const raw = config.value ?? "";
  if (config.kind === "prefix") {
    return (value: string) => value.startsWith(raw);
  }
  return (value: string) =>
    value.length > 0 && Array.from(value).every((ch) => raw.includes(ch));
}

function referenceUsernameNormalizationFn(
  spec: ReturnType<typeof resolvedUsernameNormalization>,
): ((value: string) => string) | false | undefined {
  if (spec.kind === "none") return false;
  if (spec.kind === "lowercase") return undefined;
  return (value: string) => {
    let out = value;
    for (const entry of spec.replacements) {
      out = out.replaceAll(entry.from, entry.to);
    }
    for (const ch of spec.removeChars) {
      out = out.split(ch).join("");
    }
    if (spec.lowercase) out = out.toLowerCase();
    return out;
  };
}

function referenceUsernamePluginOptions(
  config: ProfileUsernameConfig,
): Record<string, unknown> {
  const options: Record<string, unknown> = {};
  if (config.minUsernameLength !== undefined) {
    options.minUsernameLength = config.minUsernameLength;
  }
  if (config.maxUsernameLength !== undefined) {
    options.maxUsernameLength = config.maxUsernameLength;
  }
  const usernameValidator = referenceUsernameValidator(
    config.usernameValidator,
    "default",
  );
  if (usernameValidator !== undefined) options.usernameValidator = usernameValidator;
  const displayValidator = referenceUsernameValidator(
    config.displayUsernameValidator,
    "none",
  );
  if (displayValidator !== undefined) options.displayUsernameValidator = displayValidator;
  const usernameNorm = referenceUsernameNormalizationFn(
    resolvedUsernameNormalization(config.usernameNormalization, "lowercase"),
  );
  if (usernameNorm !== undefined) options.usernameNormalization = usernameNorm;
  const displayNorm = referenceUsernameNormalizationFn(
    resolvedUsernameNormalization(
      config.displayUsernameNormalization,
      "none",
    ),
  );
  if (displayNorm !== undefined) options.displayUsernameNormalization = displayNorm;
  if (config.validationOrder !== undefined) {
    options.validationOrder = config.validationOrder;
  }
  if (config.immutableUsername !== undefined) {
    options.immutableUsername = config.immutableUsername;
  }
  if (config.displayUsername !== undefined) {
    options.displayUsername = config.displayUsername;
  }
  if (config.schema !== undefined) options.schema = config.schema;
  return options;
}

async function loadReferenceAccessModule(
  cloneRequire: ReturnType<typeof createRequire>,
): Promise<{
  createAccessControl: (statements: Record<string, string[]>) => {
    newRole: (statements: Record<string, string[]>) => unknown;
    statements: Record<string, string[]>;
  };
}> {
  const entry = cloneRequire.resolve("better-auth/plugins/access");
  const loaded = (await import(pathToFileURL(entry).href)) as {
    createAccessControl?: (statements: Record<string, string[]>) => {
      newRole: (statements: Record<string, string[]>) => unknown;
      statements: Record<string, string[]>;
    };
    default?: unknown;
  };
  const factory =
    loaded.createAccessControl ??
    (isRecord(loaded.default) &&
    typeof loaded.default.createAccessControl === "function"
      ? (loaded.default.createAccessControl as (statements: Record<string, string[]>) => {
          newRole: (statements: Record<string, string[]>) => unknown;
          statements: Record<string, string[]>;
        })
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference access control module is unavailable");
  }
  return { createAccessControl: factory };
}

const ORGANIZATION_DEFAULT_STATEMENTS: Record<string, string[]> = {
  organization: ["update", "delete"],
  member: ["create", "update", "delete"],
  invitation: ["create", "cancel"],
  team: ["create", "update", "delete"],
  ac: ["create", "read", "update", "delete"],
};

function organizationDataContains(value: unknown, needle: string): boolean {
  if (typeof value === "string") return value === needle;
  if (Array.isArray(value)) {
    return value.some((entry) => organizationDataContains(entry, needle));
  }
  if (isRecord(value)) {
    return Object.values(value).some((entry) =>
      organizationDataContains(entry, needle),
    );
  }
  return false;
}

function organizationHookError(kind: string): Error {
  const after = kind.startsWith("after");
  const failure = new Error(
    after ? "Organization hook failed" : "Organization hook vetoed",
  );
  failure.name = "APIError";
  return Object.assign(failure, {
    status: "BAD_REQUEST",
    statusCode: 400,
    body: {
      message: after ? "Organization hook failed" : "Organization hook vetoed",
      code: after ? "ORGANIZATION_HOOK_FAILED" : "ORGANIZATION_HOOK_VETOED",
    },
    headers: {},
  });
}

async function referenceOrganizationPluginOptions(
  config: ProfileOrganizationConfig,
  cloneRequire: ReturnType<typeof createRequire>,
  profile?: ReferenceProfile,
  emitEffect?: (effect: Record<string, unknown>) => void,
): Promise<Record<string, unknown>> {
  const options: Record<string, unknown> = {};
  if (config.allowUserToCreateOrganization !== undefined) {
    options.allowUserToCreateOrganization = config.allowUserToCreateOrganization;
  }
  if (config.organizationLimit !== undefined) {
    options.organizationLimit = config.organizationLimit;
  }
  if (config.creatorRole !== undefined) options.creatorRole = config.creatorRole;
  if (config.membershipLimit !== undefined) {
    options.membershipLimit = config.membershipLimit;
  }
  if (config.invitationExpiresIn !== undefined) {
    options.invitationExpiresIn = config.invitationExpiresIn;
  }
  if (config.invitationLimit !== undefined) {
    options.invitationLimit = config.invitationLimit;
  }
  if (config.cancelPendingInvitationsOnReInvite !== undefined) {
    options.cancelPendingInvitationsOnReInvite =
      config.cancelPendingInvitationsOnReInvite;
  }
  if (config.requireEmailVerificationOnInvitation !== undefined) {
    options.requireEmailVerificationOnInvitation =
      config.requireEmailVerificationOnInvitation;
  }
  if (config.disableOrganizationDeletion !== undefined) {
    options.disableOrganizationDeletion = config.disableOrganizationDeletion;
  }
  if (config.teams !== undefined) {
    const teams: Record<string, unknown> = {
      enabled: config.teams.enabled,
    };
    if (config.teams.defaultTeam !== undefined) {
      teams.defaultTeam = {
        enabled: config.teams.defaultTeam.enabled ?? true,
      };
    }
    if (config.teams.maximumTeams !== undefined) {
      teams.maximumTeams = config.teams.maximumTeams;
    }
    if (config.teams.maximumMembersPerTeam !== undefined) {
      teams.maximumMembersPerTeam = config.teams.maximumMembersPerTeam;
    }
    if (config.teams.allowRemovingAllTeams !== undefined) {
      teams.allowRemovingAllTeams = config.teams.allowRemovingAllTeams;
    }
    options.teams = teams;
  }
  if (config.dynamicAccessControl !== undefined) {
    options.dynamicAccessControl = {
      enabled: config.dynamicAccessControl.enabled,
      ...(config.dynamicAccessControl.maximumRolesPerOrganization !== undefined
        ? {
            maximumRolesPerOrganization:
              config.dynamicAccessControl.maximumRolesPerOrganization,
          }
        : {}),
    };
  }
  if (config.schema !== undefined) options.schema = config.schema;
  if (config.statements !== undefined || config.roles !== undefined) {
    const access = await loadReferenceAccessModule(cloneRequire);
    const statements = config.statements ?? ORGANIZATION_DEFAULT_STATEMENTS;
    const ac = access.createAccessControl(statements);
    options.ac = ac;
    if (config.roles !== undefined) {
      const roles: Record<string, unknown> = {};
      for (const [name, roleStatements] of Object.entries(config.roles)) {
        roles[name] = ac.newRole(roleStatements);
      }
      options.roles = roles;
    }
  }
  if (config.hooks !== undefined && config.hooks.length > 0) {
    const hooks: Record<string, unknown> = {};
    const byKind = new Map<string, typeof config.hooks>();
    for (const fixture of config.hooks) {
      const kind = fixture.hook.slice("organization.".length);
      const list = byKind.get(kind) ?? [];
      list.push(fixture);
      byKind.set(kind, list);
    }
    for (const [kind, fixtures] of byKind) {
      hooks[kind] = async (data: unknown) => {
        let patch: Record<string, unknown> | null = null;
        for (const fixture of fixtures) {
          if (
            fixture.vetoValue !== undefined &&
            organizationDataContains(data, fixture.vetoValue)
          ) {
            throw organizationHookError(kind);
          }
          if (emitEffect !== undefined) {
            emitEffect({
              kind: "hook",
              name: fixture.name,
              data,
            });
          }
          if (fixture.data !== undefined) {
            patch = { ...(patch ?? {}), ...fixture.data };
          }
        }
        return patch === null ? undefined : { data: patch };
      };
    }
    options.organizationHooks = hooks;
  }
  if (config.invitationEmail !== undefined && profile !== undefined) {
    const invitationEmail = config.invitationEmail;
    const invitationOrigin = profile.origin;
    options.sendInvitationEmail = async (data: unknown) => {
      if (!isRecord(data) || typeof data.email !== "string") {
        throw new Error("Invalid organization invitation payload");
      }
      const organization = isRecord(data.organization) ? data.organization : {};
      const inviter = isRecord(data.inviter) ? data.inviter : {};
      const inviterUser = isRecord(inviter.user) ? inviter.user : {};
      const invitationId = typeof data.id === "string" ? data.id : "";
      const invitationLink = `${invitationOrigin}/organization/invitation/${encodeURIComponent(invitationId)}`;
      const role = typeof data.role === "string" ? data.role : "";
      const organizationId =
        typeof organization.id === "string" ? organization.id : "";
      const organizationName =
        typeof organization.name === "string" ? organization.name : "";
      const organizationSlug =
        typeof organization.slug === "string" ? organization.slug : "";
      const inviterName =
        typeof inviterUser.name === "string" ? inviterUser.name : "";
      const inviterEmail =
        typeof inviterUser.email === "string" ? inviterUser.email : "";
      if (profile.delivery !== undefined) {
        await deliverProfileMessage(
          profile,
          {
            channel: "email",
            recipient: data.email,
            template: invitationEmail.template,
            variables: {
              name: data.email,
              email: data.email,
              role,
              invitationId,
              organizationId,
              organizationName,
              organizationSlug,
              inviterName,
              inviterEmail,
              link: invitationLink,
              url: invitationLink,
            },
          },
          process.env,
        );
      }
      if (invitationEmail.effect !== undefined && emitEffect !== undefined) {
        emitEffect({
          kind: "delivery",
          name: invitationEmail.effect,
          channel: "email",
          target: data.email,
          url: "",
          data: {
            template: invitationEmail.template,
            invitationId,
            role,
            organizationId,
          },
        });
      }
    };
  }
  return options;
}

export async function migrateReference(
  profile: Profile,
  url: string,
): Promise<void> {
  assertLoopbackPostgresUrl(url);
  const secrets = redactionSecrets(url, profile);
  try {
    const cloneRoot = await pinnedCloneRoot();
    const cloneRequire = createRequire(
      resolve(cloneRoot, "packages/better-auth/package.json"),
    );
    const migrationEntry = cloneRequire.resolve("better-auth/db/migration");
    const { getMigrations } = (await import(
      pathToFileURL(migrationEntry).href
    )) as {
      getMigrations: (
        options: Record<string, unknown>,
      ) => Promise<{ runMigrations(): Promise<void> }>;
    };

    const pool = new Pool({ connectionString: url, max: 2 });
    pool.on("error", () => {});
    try {
      const config = referenceProfile(profile);
      const options = referenceAuthOptions(
        config,
        databaseOption(pool, config.schema, cloneRequire, config.databaseCasing),
      );
      if (config.anonymous !== undefined) {
        const factory = await loadReferenceAnonymousFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceAnonymousPluginOptions(config.anonymous)),
        ];
      }
      if (config.username !== undefined) {
        const factory = await loadReferenceUsernameFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceUsernamePluginOptions(config.username)),
        ];
      }
      if (config.emailOtp !== undefined) {
        const factory = await loadReferenceEmailOtpFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceEmailOtpPluginOptions(config.emailOtp)),
        ];
      }
      if (config.phoneNumber !== undefined) {
        const factory = await loadReferencePhoneNumberFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referencePhoneNumberPluginOptions(config.phoneNumber)),
        ];
      }
      if (config.magicLink !== undefined) {
        const factory = await loadReferenceMagicLinkFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceMagicLinkPluginOptions(config.magicLink)),
        ];
      }
      if (config.multiSession !== undefined) {
        const factory = await loadReferenceMultiSessionFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceMultiSessionPluginOptions(config.multiSession)),
        ];
      }
      if (config.lastLoginMethod !== undefined) {
        const factory = await loadReferenceLastLoginMethodFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceLastLoginMethodPluginOptions(config.lastLoginMethod)),
        ];
      }
      if (config.customSession !== undefined && config.customSession.enabled) {
        const factory = await loadReferenceCustomSessionFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          referenceCustomSessionPlugin(
            factory,
            config,
            options,
            config.customSession,
          ),
        ];
      }
      if (config.twoFactor !== undefined) {
        const factory = await loadReferenceTwoFactorFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceTwoFactorPluginOptions(config.twoFactor)),
        ];
      }
      if (config.organization !== undefined) {
        const factory = await loadReferenceOrganizationFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(
            await referenceOrganizationPluginOptions(
              config.organization,
              cloneRequire,
            ),
          ),
        ];
      }
      if (config.admin !== undefined) {
        const factory = await loadReferenceAdminFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(
            await referenceAdminPluginOptions(config.admin, cloneRequire),
          ),
        ];
      }
      if (config.bearer !== undefined) {
        const factory = await loadReferenceBearerFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceBearerPluginOptions(config.bearer)),
        ];
      }
      if (config.oneTimeToken !== undefined) {
        const factory = await loadReferenceOneTimeTokenFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceOneTimeTokenPluginOptions(config.oneTimeToken)),
        ];
      }
      if (config.expo !== undefined) {
        const factory = await loadReferenceExpoFactory();
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceExpoPluginOptions(config.expo)),
        ];
      }
      if (config.electron !== undefined) {
        const factory = await loadReferenceElectronFactory();
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceElectronPluginOptions(config.electron)),
        ];
      }
      if (config.stripe !== undefined) {
        const { stripePlugin, StripeCtor } = await loadReferenceStripeFactory();
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          stripePlugin(referenceStripePluginOptions(config.stripe, StripeCtor)),
        ];
      }
      if (config.apiKey !== undefined) {
        const factory = await loadReferenceApiKeyFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        const args = referenceApiKeyPluginArgs(config.apiKey);
        options.plugins = [
          ...existingPlugins,
          factory(...args),
        ];
      }
      if (config.jwt !== undefined) {
        const factory = await loadReferenceJwtFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceJwtPluginOptions(config.jwt)),
        ];
      }
      if (config.passkey !== undefined) {
        const factory = await loadReferencePasskeyFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referencePasskeyPluginOptions(config.passkey)),
        ];
      }
      if (config.siwe !== undefined) {
        const factory = await loadReferenceSiweFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceSiwePluginOptions(config.siwe)),
        ];
      }
      if (config.deviceAuthorization !== undefined) {
        const factory = config.deviceAuthorization.oauthProviderDeviceGrant
          ? await loadReferenceOAuthDeviceAuthorizationFactory(cloneRequire)
          : await loadReferenceDeviceAuthorizationFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(
            referenceDeviceAuthorizationPluginOptions(
              config.deviceAuthorization,
            ),
          ),
        ];
      }
      if (config.mcp !== undefined) {
        const mcpModule = await loadReferenceMcpModule();
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          mcpModule.mcp(referenceMcpPluginOptions(config.oauthProvider, config.mcp)),
        ];
      } else if (config.oauthProvider !== undefined) {
        const factory = await loadReferenceOAuthProviderFactory(cloneRequire);
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          factory(referenceOAuthProviderPluginOptions(config.oauthProvider)),
        ];
      }
      if (config.cimd !== undefined) {
        const cimdModule = await loadReferenceCimdModule();
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          cimdModule.cimd(referenceCimdPluginOptions(config.cimd)),
        ];
      }
      if (config.sso !== undefined) {
        const ssoFactory = await loadReferenceSsoFactory();
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          ssoFactory(await referenceSsoPluginOptions(config.sso)),
        ];
      }
      if (config.scim !== undefined) {
        const scimModule = await loadReferenceScimModule();
        const existingPlugins = Array.isArray(options.plugins)
          ? [...options.plugins]
          : [];
        options.plugins = [
          ...existingPlugins,
          referenceScimPlugin(scimModule, config.scim),
        ];
      }
      await getMigrations(options).then((migrations) =>
        migrations.runMigrations(),
      );
    } finally {
      await pool.end();
    }
  } catch (error) {
    throw redactError(error, secrets);
  }
}


function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(",")}}`;
}

/// Migration schema depends only on schema/model configuration and plugin
/// schema definitions, not on pairing origins, keys, delivery endpoints or
/// runtime options such as session lifetimes or rate-limit budgets. Return a
/// canonical signature for template database caching, or null when the
/// profile cannot be serialized safely (fall back to direct migration).
export function referenceMigrationCacheKey(profile: Profile): string | null {
  try {
    const reference = referenceProfile(profile);
    const options = reference.options as Record<string, unknown>;
    const advanced = isRecord(options.advanced) ? options.advanced : undefined;
    const advancedDatabase =
      advanced && isRecord(advanced.database) ? advanced.database : undefined;
    const rateLimit = isRecord(options.rateLimit) ? options.rateLimit : undefined;
    const rateLimitSchema =
      rateLimit?.storage === "database"
        ? {
            storage: "database",
            modelName: rateLimit.modelName,
            fields: rateLimit.fields,
          }
        : undefined;
    const schemaModel = (value: unknown): unknown => {
      if (!isRecord(value)) return undefined;
      const picked: Record<string, unknown> = {};
      for (const field of [
        "modelName",
        "fields",
        "additionalFields",
        "storeSessionInDatabase",
        "storeInDatabase",
      ]) {
        if (value[field] !== undefined) picked[field] = value[field];
      }
      return Object.keys(picked).length > 0 ? picked : undefined;
    };
    const generateId = advancedDatabase?.generateId;
    const idMode =
      generateId === "uuid" ? "uuid" : generateId === "serial" ? "serial" : "text";
    const twoFactor = reference.twoFactor
      ? {
          twoFactorTable: reference.twoFactor.twoFactorTable,
          schema: reference.twoFactor.schema,
        }
      : undefined;
    const apiKey = reference.apiKey
      ? { schema: reference.apiKey.schema }
      : undefined;
    const jwt = reference.jwt ? { schema: reference.jwt.schema } : undefined;
    const passkey = reference.passkey
      ? { schema: reference.passkey.schema }
      : undefined;
    const siwe = reference.siwe
      ? { schema: reference.siwe.schema }
      : undefined;
    const deviceAuthorization = reference.deviceAuthorization
      ? { schema: reference.deviceAuthorization.schema }
      : undefined;
    const oauthProvider = reference.oauthProvider
      ? { schema: reference.oauthProvider.schema }
      : undefined;
    const sso = reference.sso
      ? {
          schema: reference.sso.schema,
          domainVerification: reference.sso.domainVerification?.enabled === true,
        }
      : undefined;
    const scim = reference.scim
      ? {
          schema: reference.scim.schema,
          managedConnections:
            reference.scim.managedConnections !== undefined
              ? {
                  maxActiveCredentials:
                    reference.scim.managedConnections.maxActiveCredentials,
                }
              : undefined,
        }
      : undefined;
    const organization = reference.organization
      ? {
          schema: reference.organization.schema,
          teams: reference.organization.teams
            ? { enabled: reference.organization.teams.enabled }
            : undefined,
          dynamicAccessControl: reference.organization.dynamicAccessControl
            ? { enabled: reference.organization.dynamicAccessControl.enabled }
            : undefined,
        }
      : undefined;
    const admin = reference.admin ? { schema: reference.admin.schema } : undefined;
    const anonymous = reference.anonymous
      ? { schema: reference.anonymous.schema }
      : undefined;
    const username = reference.username
      ? {
          schema: reference.username.schema,
          displayUsername: reference.username.displayUsername,
        }
      : undefined;
    const emailOtp = reference.emailOtp
      ? {
          schema: (reference.emailOtp as { schema?: unknown }).schema,
        }
      : undefined;
    const phoneNumber = reference.phoneNumber
      ? { schema: reference.phoneNumber.schema }
      : undefined;
    const lastLoginMethod =
      reference.lastLoginMethod && reference.lastLoginMethod.storeInDatabase
        ? {
            storeInDatabase: true,
            schema: reference.lastLoginMethod.schema,
          }
        : undefined;
    const stripe = reference.stripe
      ? {
          enabled: true,
          organizationEnabled: reference.stripe.organization?.enabled === true,
          subscriptionEnabled: reference.stripe.subscription?.enabled === true,
          schema: reference.stripe.schema,
        }
      : undefined;
    return canonicalJson({
      schema: reference.schema,
      user: schemaModel(options.user),
      session: schemaModel(options.session),
      account: schemaModel(options.account),
      verification: schemaModel(options.verification),
      rateLimit: rateLimitSchema,
      generateId: idMode,
      plugins: options.plugins,
      twoFactor,
      apiKey,
      jwt,
      passkey,
      siwe,
      deviceAuthorization,
      oauthProvider,
      sso,
      scim,
      organization,
      admin,
      anonymous,
      username,
      emailOtp,
      phoneNumber,
      lastLoginMethod,
      stripe,
    });
  } catch {
    return null;
  }
}

type WorkerEnvValue = (name: string, label: string) => string;

function referenceSocialProviderOptions(
  id: string,
  config: Record<string, unknown>,
  envValue: WorkerEnvValue,
): Record<string, unknown> {
  const cfg = config as Record<string, any>;
  const providerOptions: Record<string, unknown> = {
    ...(cfg.clientSecretEnv
      ? { clientSecret: envValue(cfg.clientSecretEnv, `${id} client secret`) }
      : {}),
    disableDefaultScope: cfg.disableDefaultScope ?? false,
    scope: cfg.scope ?? [],
    disableImplicitSignUp: cfg.disableImplicitSignUp ?? false,
    disableSignUp: cfg.disableSignUp ?? false,
    requireEmailVerification: cfg.requireEmailVerification ?? false,
    overrideUserInfoOnSignIn: cfg.overrideUserInfoOnSignIn ?? false,
  };
  if (id === "tiktok") {
    providerOptions.clientKey = envValue(cfg.clientKeyEnv, "tiktok client key");
  } else {
    providerOptions.clientId = envValue(cfg.clientIdEnv, `${id} client id`);
    if (cfg.clientKeyEnv) {
      providerOptions.clientKey = envValue(cfg.clientKeyEnv, `${id} client key`);
    }
  }
  if (cfg.authorizationEndpointEnv) {
    providerOptions.authorizationEndpoint = envValue(
      cfg.authorizationEndpointEnv,
      `${id} authorization endpoint`,
    );
  }
  if (cfg.prompt) providerOptions.prompt = cfg.prompt;
  if (cfg.requiresIdTokenNonce) providerOptions.requiresIdTokenNonce = true;
  if (cfg.disableIdTokenSignIn) providerOptions.disableIdTokenSignIn = true;
  if (id === "gitlab" || id === "paybin") {
    if (cfg.endpointIssuer) providerOptions.issuer = cfg.endpointIssuer;
    else if (cfg.issuer) providerOptions.issuer = cfg.issuer;
  }
  if (id === "apple") {
    if (cfg.appBundleIdentifier) providerOptions.appBundleIdentifier = cfg.appBundleIdentifier;
    if (cfg.audience) providerOptions.audience = cfg.audience;
  } else if (id === "google") {
    if (cfg.hd !== undefined) providerOptions.hd = cfg.hd;
    if (cfg.accessType) providerOptions.accessType = cfg.accessType;
    if (cfg.display) providerOptions.display = cfg.display;
    if (cfg.includeGrantedScopes !== undefined) {
      providerOptions.includeGrantedScopes = cfg.includeGrantedScopes;
    }
  } else if (id === "microsoft") {
    if (cfg.tenantId) providerOptions.tenantId = cfg.tenantId;
    if (cfg.authority) providerOptions.authority = cfg.authority;
    if (cfg.disableProfilePhoto !== undefined) {
      providerOptions.disableProfilePhoto = cfg.disableProfilePhoto;
    }
    if (cfg.profilePhotoSize !== undefined) {
      providerOptions.profilePhotoSize = cfg.profilePhotoSize;
    }
  } else if (id === "cognito") {
    if (cfg.domain) providerOptions.domain = cfg.domain;
    if (cfg.region) providerOptions.region = cfg.region;
    if (cfg.userPoolId) providerOptions.userPoolId = cfg.userPoolId;
    if (cfg.requireClientSecret !== undefined) {
      providerOptions.requireClientSecret = cfg.requireClientSecret;
    }
    if (cfg.identityProvider) providerOptions.identityProvider = cfg.identityProvider;
  } else if (id === "facebook") {
    if (cfg.fields) providerOptions.fields = cfg.fields;
    if (cfg.configId) providerOptions.configId = cfg.configId;
  } else if (id === "dropbox") {
    if (cfg.accessType) providerOptions.accessType = cfg.accessType;
  } else if (id === "reddit") {
    if (cfg.duration) providerOptions.duration = cfg.duration;
  } else if (id === "twitch") {
    if (cfg.claims) providerOptions.claims = cfg.claims;
  } else if (id === "discord") {
    if (cfg.permissions !== undefined) {
      providerOptions.permissions =
        typeof cfg.permissions === "string"
          ? Number(cfg.permissions)
          : cfg.permissions;
    }
  } else if (id === "vk") {
    if (cfg.scheme) providerOptions.scheme = cfg.scheme;
  } else if (id === "wechat") {
    if (cfg.lang) providerOptions.lang = cfg.lang;
    if (cfg.platformType) providerOptions.platformType = cfg.platformType;
  } else if (id === "paypal") {
    if (cfg.environment) providerOptions.environment = cfg.environment;
  } else if (id === "salesforce") {
    if (cfg.environment) providerOptions.environment = cfg.environment;
    if (cfg.loginUrl) providerOptions.loginUrl = cfg.loginUrl;
  } else if (id === "cloudflare" || id === "vercel") {
    if (cfg.tokenEndpointAuth) {
      providerOptions.tokenEndpointAuth = { method: cfg.tokenEndpointAuth };
    }
  } else if (id === "zoom") {
    if (cfg.pkce !== undefined) providerOptions.pkce = cfg.pkce;
  }
  const userMappings = cfg.userFieldMappings ?? [];
  const accountMappings = cfg.accountFieldMappings ?? [];
  if (userMappings.length > 0 || accountMappings.length > 0) {
    providerOptions.mapProfileToUser = (profile: unknown) => {
      const out: Record<string, unknown> = {};
      if (isRecord(profile)) {
        for (const mapping of userMappings) {
          if (profile[mapping.source] !== undefined) {
            out[mapping.target] = profile[mapping.source];
          }
        }
        for (const mapping of accountMappings) {
          if (
            profile[mapping.source] !== undefined &&
            out[mapping.source] === undefined
          ) {
            out[mapping.source] = profile[mapping.source];
          }
        }
      }
      return out;
    };
    providerOptions.getAccountFields = async (
      _tokens: unknown,
      userInfo: unknown,
    ) => {
      const out: Record<string, unknown> = {};
      if (isRecord(userInfo)) {
        for (const mapping of accountMappings) {
          if (userInfo[mapping.source] !== undefined) {
            out[mapping.target] = userInfo[mapping.source];
          }
        }
      }
      return Object.keys(out).length > 0 ? out : undefined;
    };
  }
  return providerOptions;
}

function referenceSocialRewrites(
  id: string,
  config: Record<string, unknown>,
  envValue: WorkerEnvValue,
): Array<[string, string]> {
  const cfg = config as Record<string, any>;
  const pinned = pinnedProviderEndpoints(id, {
    clientId: "",
    clientSecret: "",
    domain: cfg.domain,
    region: cfg.region,
    userPoolId: cfg.userPoolId,
    tenantId: cfg.tenantId,
    authority: cfg.authority,
    endpointIssuer: cfg.endpointIssuer,
    environment: cfg.environment,
    loginUrl: cfg.loginUrl,
    profilePhotoSize: cfg.profilePhotoSize,
    redirectUri: "",
  });
  const pairs: Array<[string | undefined, string | undefined, string]> = [
    [pinned.token, cfg.tokenEndpointEnv, `${id} token endpoint`],
    [pinned.emails?.[0], cfg.emailsEndpointEnv, `${id} emails endpoint`],
    [pinned.jwks?.[0], cfg.jwksEndpointEnv, `${id} jwks endpoint`],
    [pinned.verify?.[0], cfg.verifyEndpointEnv, `${id} verify endpoint`],
    [pinned.photo?.[0], cfg.photoEndpointEnv, `${id} photo endpoint`],
    [pinned.debugToken?.[0], cfg.debugTokenEndpointEnv, `${id} debug token endpoint`],
    [pinned.refresh?.[0], cfg.refreshEndpointEnv, `${id} refresh endpoint`],
  ];
  for (const userUrl of pinned.user ?? []) {
    pairs.push([userUrl, cfg.userEndpointEnv, `${id} user endpoint`]);
  }
  const rewrites: Array<[string, string]> = [];
  for (const [from, envName, label] of pairs) {
    if (!from || !envName) continue;
    rewrites.push([from, envValue(envName, label)]);
  }
  const expanded: Array<[string, string]> = [];
  for (const [from, to] of rewrites) {
    expanded.push([from, to]);
    // betterFetch normalizes some URL path characters (e.g. @ -> %40, $ -> %24).
    const encoded = from
      .replace(/@/g, "%40")
      .replace(/\$/g, "%24");
    if (encoded !== from) expanded.push([encoded, to]);
  }
  // Match longer pinned URLs first so /user/emails wins over /user.
  expanded.sort((a, b) => b[0].length - a[0].length);
  return expanded;
}

function referenceGenericTokenEndpointAuth(
  provider: Record<string, any>,
  envValue: WorkerEnvValue,
): unknown {
  const method = provider.tokenEndpointAuth;
  if (method === undefined) return undefined;
  if (method !== "private_key_jwt") return { method };
  const assertion = provider.clientAssertion;
  if (!isRecord(assertion)) {
    throw new Error("Reference generic OAuth private_key_jwt requires clientAssertion");
  }
  if (assertion.kind === "static") {
    return {
      method: "private_key_jwt",
      getClientAssertion: async () => assertion.assertion as string,
    };
  }
  if (assertion.kind !== "rs256_jwk") {
    throw new Error("Unsupported reference generic OAuth clientAssertion");
  }
  const raw = envValue(
    assertion.privateKeyJwkEnv as string,
    "generic OAuth client assertion JWK",
  );
  let jwk: Record<string, unknown>;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!isRecord(parsed)) throw new Error("not object");
    jwk = parsed;
  } catch {
    throw new Error("Invalid generic OAuth client assertion JWK");
  }
  const key = createPrivateKey({ key: jwk as never, format: "jwk" });
  const kid =
    typeof assertion.kid === "string"
      ? assertion.kid
      : typeof jwk.kid === "string"
        ? jwk.kid
        : undefined;
  return {
    method: "private_key_jwt",
    getClientAssertion: async ({
      clientId,
      tokenEndpoint,
    }: {
      clientId: string;
      tokenEndpoint: string;
    }) => {
      const header: Record<string, unknown> = { alg: "RS256", typ: "JWT" };
      if (kid) header.kid = kid;
      const now = Math.floor(Date.now() / 1000);
      const payload = {
        iss: clientId,
        sub: clientId,
        aud: tokenEndpoint,
        iat: now,
        exp: now + 120,
        jti: randomUUID(),
      };
      const encodedHeader = Buffer.from(JSON.stringify(header)).toString("base64url");
      const encodedPayload = Buffer.from(JSON.stringify(payload)).toString("base64url");
      const input = `${encodedHeader}.${encodedPayload}`;
      const signer = createSign("RSA-SHA256");
      signer.update(input);
      signer.end();
      return `${input}.${signer.sign(key).toString("base64url")}`;
    },
  };
}

async function referenceGenericOAuthBuild(
  cloneRequire: ReturnType<typeof createRequire>,
  config: Record<string, unknown>,
  envValue: WorkerEnvValue,
  send: (message: unknown) => void,
): Promise<{ factory: (options: Record<string, unknown>) => unknown; configs: Record<string, unknown>[]; rewrites: Array<[string, string]> }> {
  const entry = cloneRequire.resolve("better-auth/plugins/generic-oauth");
  const loaded = (await import(pathToFileURL(entry).href)) as Record<string, unknown> & {
    default?: Record<string, unknown>;
  };
  const factory =
    (typeof loaded.genericOAuth === "function"
      ? (loaded.genericOAuth as (options: Record<string, unknown>) => unknown)
      : undefined) ??
    (isRecord(loaded.default) && typeof loaded.default.genericOAuth === "function"
      ? (loaded.default.genericOAuth as (options: Record<string, unknown>) => unknown)
      : undefined);
  if (typeof factory !== "function") {
    throw new Error("Reference generic OAuth plugin is unavailable");
  }
  const providers = Array.isArray(config.providers) ? config.providers : [];
  const configs: Record<string, unknown>[] = [];
  const rewrites: Array<[string, string]> = [];
  for (const rawProvider of providers) {
    if (!isRecord(rawProvider)) continue;
    const provider = rawProvider as Record<string, any>;
    const clientId = envValue(provider.clientIdEnv, `${provider.providerId} client id`);
    const clientSecret = provider.clientSecretEnv
      ? envValue(provider.clientSecretEnv, `${provider.providerId} client secret`)
      : undefined;
    const tokenEndpointAuth = referenceGenericTokenEndpointAuth(provider, envValue);
    const baseOptions: Record<string, unknown> = {
      clientId,
      ...(clientSecret !== undefined ? { clientSecret } : {}),
      ...(tokenEndpointAuth !== undefined ? { tokenEndpointAuth } : {}),
      ...(provider.scopes !== undefined ? { scopes: provider.scopes } : {}),
      ...(provider.redirectURI !== undefined ? { redirectURI: provider.redirectURI } : {}),
      ...(provider.postLogoutRedirectURI !== undefined
        ? { postLogoutRedirectURI: provider.postLogoutRedirectURI }
        : {}),
      ...(provider.disableProviderLogout !== undefined
        ? { disableProviderLogout: provider.disableProviderLogout }
        : {}),
      ...(provider.pkce !== undefined ? { pkce: provider.pkce } : {}),
      ...(provider.disableImplicitSignUp !== undefined
        ? { disableImplicitSignUp: provider.disableImplicitSignUp }
        : {}),
      ...(provider.disableSignUp !== undefined
        ? { disableSignUp: provider.disableSignUp }
        : {}),
      ...(provider.overrideUserInfo !== undefined
        ? { overrideUserInfo: provider.overrideUserInfo }
        : {}),
    };
    let built: Record<string, unknown>;
    const preset = provider.preset;
    if (typeof preset === "string" && preset.length > 0) {
      const helper = loaded[preset];
      if (typeof helper !== "function") {
        throw new Error(`Reference generic OAuth preset ${preset} is unavailable`);
      }
      const presetArgs: Record<string, unknown> = { ...baseOptions };
      if (preset === "auth0") presetArgs.domain = provider.domain;
      else if (preset === "keycloak" || preset === "okta") presetArgs.issuer = provider.issuer;
      else if (preset === "microsoftEntraId") presetArgs.tenantId = provider.tenantId;
      else if (preset === "line" && provider.providerId) presetArgs.providerId = provider.providerId;
      built = (helper as (options: Record<string, unknown>) => Record<string, unknown>)(
        presetArgs,
      );
    } else {
      built = {
        providerId: provider.providerId,
        ...baseOptions,
      };
    }
    const pinnedSnapshot: Record<string, unknown> = { ...built };
    const addRewrite = (from: unknown, envName: unknown, label: string) => {
      if (typeof from !== "string" || from.length === 0 || typeof envName !== "string") return;
      const to = envValue(envName, label);
      if (to !== from) rewrites.push([from, to]);
    };
    addRewrite(pinnedSnapshot.discoveryUrl, provider.discoveryUrlEnv, "discovery URL");
    addRewrite(pinnedSnapshot.authorizationUrl, provider.authorizationUrlEnv, "authorization URL");
    addRewrite(pinnedSnapshot.tokenUrl, provider.tokenUrlEnv, "token URL");
    addRewrite(pinnedSnapshot.userInfoUrl, provider.userInfoUrlEnv, "userinfo URL");
    addRewrite(pinnedSnapshot.endSessionEndpoint, provider.endSessionEndpointEnv, "end session endpoint");
    // Direct overrides: env-backed endpoints and explicit typed options.
    built.providerId = provider.providerId;
    if (provider.name !== undefined) built.name = provider.name;
    if (provider.discoveryUrlEnv !== undefined) {
      built.discoveryUrl = envValue(provider.discoveryUrlEnv, "discovery URL");
    }
    if (provider.authorizationUrlEnv !== undefined) {
      built.authorizationUrl = envValue(provider.authorizationUrlEnv, "authorization URL");
    }
    if (provider.tokenUrlEnv !== undefined) {
      built.tokenUrl = envValue(provider.tokenUrlEnv, "token URL");
    }
    if (provider.userInfoUrlEnv !== undefined) {
      built.userInfoUrl = envValue(provider.userInfoUrlEnv, "userinfo URL");
    }
    if (provider.endSessionEndpointEnv !== undefined) {
      built.endSessionEndpoint = envValue(provider.endSessionEndpointEnv, "end session endpoint");
    }
    if (provider.requireIdTokenVerification !== undefined) {
      built.requireIdTokenVerification = provider.requireIdTokenVerification;
    }
    if (provider.scopes !== undefined) built.scopes = provider.scopes;
    if (provider.redirectURI !== undefined) built.redirectURI = provider.redirectURI;
    if (provider.responseType !== undefined) built.responseType = provider.responseType;
    if (provider.responseMode !== undefined) built.responseMode = provider.responseMode;
    if (provider.prompt !== undefined) built.prompt = provider.prompt;
    if (provider.pkce !== undefined) built.pkce = provider.pkce;
    if (provider.accessType !== undefined) built.accessType = provider.accessType;
    if (provider.accessTokenExpiresIn !== undefined) {
      built.accessTokenExpiresIn = provider.accessTokenExpiresIn;
    }
    if (provider.authorizationUrlParams !== undefined) {
      built.authorizationUrlParams = provider.authorizationUrlParams;
    }
    if (provider.tokenUrlParams !== undefined) built.tokenUrlParams = provider.tokenUrlParams;
    if (provider.disableImplicitSignUp !== undefined) {
      built.disableImplicitSignUp = provider.disableImplicitSignUp;
    }
    if (provider.disableSignUp !== undefined) built.disableSignUp = provider.disableSignUp;
    if (provider.authentication !== undefined) built.authentication = provider.authentication;
    if (provider.discoveryHeaders !== undefined) built.discoveryHeaders = provider.discoveryHeaders;
    if (provider.authorizationHeaders !== undefined) {
      built.authorizationHeaders = provider.authorizationHeaders;
    }
    if (provider.overrideUserInfo !== undefined) built.overrideUserInfo = provider.overrideUserInfo;
    if (provider.requireEmailVerification !== undefined) {
      built.requireEmailVerification = provider.requireEmailVerification;
    }
    if (provider.allowIdpInitiated !== undefined) built.allowIdpInitiated = provider.allowIdpInitiated;
    if (provider.disableIdTokenNonceBinding !== undefined) {
      built.disableIdTokenNonceBinding = provider.disableIdTokenNonceBinding;
    }
    if (tokenEndpointAuth !== undefined) built.tokenEndpointAuth = tokenEndpointAuth;
    if (provider.postLogoutRedirectURI !== undefined) {
      built.postLogoutRedirectURI = provider.postLogoutRedirectURI;
    }
    if (provider.disableProviderLogout !== undefined) {
      built.disableProviderLogout = provider.disableProviderLogout;
    }
    const emitEffect = (callback: string, effect: unknown) => {
      if (typeof effect !== "string" || effect.length === 0) return;
      send({
        type: "effect",
        effect: {
          kind: "hook",
          name: effect,
          data: { providerId: provider.providerId, callback },
        },
      });
    };
    if (isRecord(provider.accountSubject)) {
      const subject = provider.accountSubject;
      if (subject.source !== "default") {
        built.accountSubject = ({ profile: rawProfile }: { profile: Record<string, unknown> }) => {
          emitEffect("accountSubject", subject.effect);
          if (subject.source === "field") {
            return (rawProfile[subject.field as string] ?? "") as string;
          }
          return (rawProfile[subject.source as string] ?? "") as string;
        };
      } else if (typeof subject.effect === "string") {
        built.accountSubject = ({ profile: rawProfile }: { profile: Record<string, unknown> }) => {
          emitEffect("accountSubject", subject.effect);
          return (rawProfile.sub ?? rawProfile.id ?? "") as string;
        };
      }
    }
    if (isRecord(provider.refreshTokenParams)) {
      const params = provider.refreshTokenParams;
      if ("kind" in params) {
        const kind = params.kind;
        if (kind === "static") {
          built.refreshTokenParams = params.params ?? {};
        } else if (kind === "none") {
          built.refreshTokenParams = async () => {
            emitEffect("refreshTokenParams", params.effect);
            return undefined;
          };
        } else if (kind === "fail") {
          built.refreshTokenParams = async () => {
            emitEffect("refreshTokenParams", params.effect);
            throw new Error("refresh token params failed");
          };
        } else if (kind === "header_scope") {
          built.refreshTokenParams = async (ctx?: { headers?: Headers }) => {
            emitEffect("refreshTokenParams", params.effect);
            const wanted = typeof params.header === "string" ? params.header : "x-active-org";
            const value = ctx?.headers?.get(wanted) ?? null;
            if (!value) return undefined;
            const param = typeof params.param === "string" ? params.param : "scope";
            const prefix = typeof params.prefix === "string" ? params.prefix : "";
            return { [param]: `${prefix}${value}` };
          };
        }
      } else {
        built.refreshTokenParams = params;
      }
    }
    if (isRecord(provider.getToken)) {
      const fixture = provider.getToken;
      built.getToken = async () => {
        emitEffect("getToken", fixture.effect);
        if (fixture.fail === true) {
          throw new Error("Custom getToken failed");
        }
        const tokens: Record<string, unknown> = { raw: {} };
        if (fixture.accessToken !== undefined) tokens.accessToken = fixture.accessToken;
        if (fixture.refreshToken !== undefined) tokens.refreshToken = fixture.refreshToken;
        if (fixture.idToken !== undefined) tokens.idToken = fixture.idToken;
        if (fixture.tokenType !== undefined) tokens.tokenType = fixture.tokenType;
        if (fixture.scopes !== undefined) tokens.scopes = fixture.scopes;
        if (typeof fixture.expiresIn === "number") {
          tokens.accessTokenExpiresAt = new Date(Date.now() + fixture.expiresIn * 1000);
        }
        return tokens;
      };
    }
    if (isRecord(provider.getUserInfo)) {
      const fixture = provider.getUserInfo;
      built.getUserInfo = async () => {
        emitEffect("getUserInfo", fixture.effect);
        if (fixture.nullResult === true) return null;
        return structuredClone(fixture.profile);
      };
    }
    if (isRecord(provider.mapProfileToUser)) {
      const fixture = provider.mapProfileToUser;
      built.mapProfileToUser = async () => {
        emitEffect("mapProfileToUser", fixture.effect);
        const mapped: Record<string, unknown> = {};
        if (fixture.name !== undefined) mapped.name = fixture.name;
        if (fixture.email !== undefined) mapped.email = fixture.email;
        if (fixture.image !== undefined) mapped.image = fixture.image;
        if (fixture.emailVerified !== undefined) mapped.emailVerified = fixture.emailVerified;
        if (isRecord(fixture.fields)) {
          for (const [key, value] of Object.entries(fixture.fields)) {
            mapped[key] = value;
          }
        }
        return mapped;
      };
    }
    if (typeof provider.preset === "string") {
      const userInfoEnv = provider.userInfoUrlEnv;
      if (typeof userInfoEnv === "string") {
        const target = envValue(userInfoEnv, "userinfo URL");
        const pinnedCallbacks: Record<string, string> = {
          gumroad: "https://api.gumroad.com/v2/user",
          hubspot: "https://api.hubapi.com/oauth/v1/access-tokens",
          line: "https://api.line.me/oauth2/v2.1/userinfo",
          microsoftEntraId: "https://graph.microsoft.com/oidc/userinfo",
          slack: "https://slack.com/api/openid.connect.userInfo",
          patreon: "https://www.patreon.com/api/oauth2/v2/identity",
          yandex: "https://login.yandex.ru/info",
        };
        const pinned = pinnedCallbacks[provider.preset];
        if (pinned) rewrites.push([pinned, target]);
      }
    }
    configs.push(built);
  }
  const expanded: Array<[string, string]> = [];
  for (const [from, to] of rewrites) {
    expanded.push([from, to]);
    const encoded = from.replace(/@/g, "%40").replace(/\$/g, "%24");
    if (encoded !== from) expanded.push([encoded, to]);
  }
  expanded.sort((a, b) => b[0].length - a[0].length);
  return { factory, configs, rewrites: expanded };
}

function referenceWorkerEnv(config: ReferenceProfile): NodeJS.ProcessEnv {
  const workerEnv: NodeJS.ProcessEnv = {
    ...process.env,
    BLOODY_REFERENCE_WORKER: "1",
    NODE_ENV: config.nodeEnv ?? "test",
  };
  delete workerEnv.BETTER_AUTH_SECRET;
  delete workerEnv.BETTER_AUTH_SECRETS;
  delete workerEnv.AUTH_SECRET;
  // Match the requested NODE_ENV mode; an inherited Vitest TEST flag would
  // otherwise force upstream isTest() behavior in production profiles.
  delete workerEnv.TEST;
  if (config.oauth?.trustRootsEnv) {
    const caPath = process.env[config.oauth.trustRootsEnv];
    if (caPath && caPath.length > 0) {
      workerEnv.NODE_EXTRA_CA_CERTS = caPath;
    }
  }
  rewriteFixtureEnv(workerEnv);
  return workerEnv;
}

function serializedWorkerEnv(
  env: NodeJS.ProcessEnv,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === "string") out[key] = value;
  }
  return out;
}

function referenceEnvKey(env: NodeJS.ProcessEnv): string {
  return `${env.NODE_ENV ?? ""}\u0000${env.NODE_EXTRA_CA_CERTS ?? ""}\u0000${env.BLOOD_TEST_DNS_RESOLVER ?? ""}`;
}

type ReferenceWorkerHandle = {
  child: ChildProcess;
  envKey: string;
  exited: boolean;
  poolable: boolean;
  effectListeners: Set<PeerEffectListener>;
  redact: (text: string) => string;
  init(
    profile: ReferenceProfile,
    databaseUrl: string,
    cloneRoot: string,
    env: Record<string, string>,
  ): Promise<string>;
  direct(operation: string, input: object): Promise<unknown>;
  reset(): Promise<void>;
  rejectPending(error: Error): void;
  kill(): Promise<void>;
};

const referenceIdleWorkers = new Map<string, ReferenceWorkerHandle[]>();
const liveReferenceWorkers = new Set<ReferenceWorkerHandle>();
const REFERENCE_POOL_MAX_IDLE = (() => {
  const raw = process.env.BLOODY_REFERENCE_POOL_SIZE;
  if (raw === undefined || raw === "") return 4;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : 4;
})();
let closingReferencePool = false;

process.once("exit", () => {
  for (const handle of liveReferenceWorkers) {
    try {
      handle.child.kill("SIGKILL");
    } catch {
      // Process already exited.
    }
  }
});

function removeIdleReferenceWorker(handle: ReferenceWorkerHandle): void {
  const list = referenceIdleWorkers.get(handle.envKey);
  if (!list) return;
  const index = list.indexOf(handle);
  if (index >= 0) list.splice(index, 1);
  if (list.length === 0) referenceIdleWorkers.delete(handle.envKey);
}

function spawnReferenceWorker(
  envKey: string,
  workerEnv: NodeJS.ProcessEnv,
): ReferenceWorkerHandle {
  const workerArgs = [
    "--smol",
    fileURLToPath(import.meta.url),
    "--reference-worker",
  ];
  const child = spawn(process.execPath, workerArgs, {
    cwd: COMPAT_ROOT,
    stdio: ["ignore", "pipe", "pipe", "ipc"],
    env: workerEnv,
  });

  let exited = false;
  let stderr = "";
  let nextId = 1;
  let redact: (text: string) => string = (text) => text;
  let readyResolve: ((url: string) => void) | null = null;
  let readyReject: ((error: Error) => void) | null = null;
  let resetResolve: (() => void) | null = null;
  let resetReject: ((error: Error) => void) | null = null;
  let killPromise: Promise<void> | null = null;
  const effectListeners = new Set<PeerEffectListener>();
  const pending = new Map<
    number,
    {
      resolve: (value: unknown) => void;
      reject: (error: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  let exitResolve!: () => void;
  const exitPromise = new Promise<void>((resolve) => {
    exitResolve = resolve;
  });
  let handle!: ReferenceWorkerHandle;

  const rejectPending = (error: Error): void => {
    for (const [id, entry] of pending) {
      clearTimeout(entry.timer);
      entry.reject(error);
      pending.delete(id);
    }
  };
  const markExited = (error: Error): void => {
    if (exited) return;
    exited = true;
    handle.exited = true;
    removeIdleReferenceWorker(handle);
    liveReferenceWorkers.delete(handle);
    effectListeners.clear();
    rejectPending(error);
    const rejectReady = readyReject;
    readyResolve = null;
    readyReject = null;
    rejectReady?.(error);
    const rejectReset = resetReject;
    resetResolve = null;
    resetReject = null;
    rejectReset?.(error);
    exitResolve();
  };

  const appendBounded = (current: string, chunk: Buffer): string =>
    (current + chunk.toString("utf8")).slice(-8192);
  child.stdout?.resume();
  child.stderr?.on("data", (chunk: Buffer) => {
    stderr = appendBounded(stderr, chunk);
  });
  child.once("error", (error) => {
    markExited(
      new Error(`Reference peer failed to start: ${redact(error.message)}`),
    );
  });
  child.once("exit", (code, signal) => {
    const detail = [
      code !== null ? `code ${code}` : null,
      signal ? `signal ${signal}` : null,
    ]
      .filter((part): part is string => part !== null)
      .join(", ");
    const diagnostic = stderr.trim() ? `: ${redact(stderr.trim())}` : "";
    markExited(
      new Error(
        `Reference peer exited (${detail || "unknown"})${diagnostic}`,
      ),
    );
  });
  child.on("message", (message: unknown) => {
    if (!isRecord(message)) return;
    if (message.type === "ready" && typeof message.url === "string") {
      const resolveReady = readyResolve;
      readyResolve = null;
      readyReject = null;
      resolveReady?.(message.url);
      return;
    }
    if (message.type === "init-error" && typeof message.message === "string") {
      const rejectReady = readyReject;
      readyResolve = null;
      readyReject = null;
      rejectReady?.(
        new Error(
          `Reference peer failed to initialize: ${redact(message.message)}`,
        ),
      );
      return;
    }
    if (message.type === "reset-done") {
      const resolveReset = resetResolve;
      resetResolve = null;
      resetReject = null;
      resolveReset?.();
      return;
    }
    if (message.type === "reset-error" && typeof message.message === "string") {
      const rejectReset = resetReject;
      resetResolve = null;
      resetReject = null;
      rejectReset?.(
        new Error(`Reference peer failed to reset: ${redact(message.message)}`),
      );
      return;
    }
    if (message.type === "effect") {
      const event = parsePeerEffectEvent(message.effect);
      if (!event) return;
      for (const listener of [...effectListeners]) {
        listener(event);
      }
      return;
    }
    if (message.type === "result" && typeof message.id === "number") {
      const entry = pending.get(message.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      pending.delete(message.id);
      if (message.ok === true) {
        entry.resolve(message.value);
        return;
      }
      const errorRecord = isRecord(message.error) ? message.error : {};
      const error = new Error(
        redact(
          typeof errorRecord.message === "string"
            ? errorRecord.message
            : "Reference direct call failed",
        ),
      );
      if (typeof errorRecord.name === "string") {
        error.name = redact(errorRecord.name);
      }
      entry.reject(error);
    }
  });

  handle = {
    child,
    envKey,
    exited: false,
    poolable: true,
    effectListeners,
    get redact() {
      return redact;
    },
    set redact(value: (text: string) => string) {
      redact = value;
    },
    async init(profile, databaseUrl, cloneRoot, env) {
      if (exited) throw new Error("Reference peer is closed");
      stderr = "";
      const ready = new Promise<string>((resolve, reject) => {
        readyResolve = resolve;
        readyReject = reject;
      });
      const initTimer = setTimeout(() => {
        const rejectReady = readyReject;
        readyResolve = null;
        readyReject = null;
        rejectReady?.(new Error("Timed out waiting for the reference peer"));
        try {
          child.kill("SIGTERM");
        } catch {
          // Process already exited.
        }
      }, READY_TIMEOUT_MS);
      try {
        child.send(
          {
            type: "init",
            profile,
            databaseUrl,
            cloneRoot,
            env,
          },
          (error) => {
            if (error) {
              const rejectReady = readyReject;
              readyResolve = null;
              readyReject = null;
              rejectReady?.(new Error(redact(error.message)));
            }
          },
        );
        return await ready;
      } finally {
        clearTimeout(initTimer);
      }
    },
    async direct(operation, input) {
      if (typeof operation !== "string" || operation.length === 0) {
        throw new TypeError("direct operation must be a non-empty string");
      }
      if (typeof input !== "object" || input === null || Array.isArray(input)) {
        throw new TypeError("direct input must be an object");
      }
      const payload = normalizeDirectInput(input);
      if (exited) throw new Error("Reference peer is closed");
      const id = nextId++;
      return await new Promise<unknown>((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`Direct operation timed out: ${operation}`));
        }, DIRECT_TIMEOUT_MS);
        pending.set(id, { resolve, reject, timer });
        try {
          child.send(
            { type: "direct", id, operation, input: payload },
            (error) => {
              if (error) {
                clearTimeout(timer);
                pending.delete(id);
                reject(new Error(redact(error.message)));
              }
            },
          );
        } catch (error) {
          clearTimeout(timer);
          pending.delete(id);
          reject(
            error instanceof Error
              ? new Error(redact(error.message))
              : new Error(redact(String(error))),
          );
        }
      });
    },
    async reset() {
      if (exited) throw new Error("Reference peer is closed");
      const resetPromise = new Promise<void>((resolve, reject) => {
        resetResolve = resolve;
        resetReject = reject;
      });
      const resetTimer = setTimeout(() => {
        const rejectReset = resetReject;
        resetResolve = null;
        resetReject = null;
        rejectReset?.(new Error("Timed out waiting for the reference peer reset"));
        try {
          child.kill("SIGTERM");
        } catch {
          // Process already exited.
        }
      }, 15_000);
      try {
        child.send({ type: "reset" }, (error) => {
          if (error) {
            const rejectReset = resetReject;
            resetResolve = null;
            resetReject = null;
            rejectReset?.(new Error(redact(error.message)));
          }
        });
        await resetPromise;
      } finally {
        clearTimeout(resetTimer);
      }
    },
    rejectPending,
    async kill() {
      if (killPromise) return killPromise;
      killPromise = (async () => {
        effectListeners.clear();
        if (exited) return;
        try {
          child.send({ type: "shutdown" });
        } catch {
          // The channel may already be closed.
        }
        const stopped = await Promise.race([
          exitPromise.then(() => true),
          delay(5000).then(() => false),
        ]);
        if (stopped) return;
        try {
          child.kill("SIGTERM");
        } catch {
          // Process already exited.
        }
        const terminated = await Promise.race([
          exitPromise.then(() => true),
          delay(2000).then(() => false),
        ]);
        if (!terminated) {
          try {
            child.kill("SIGKILL");
          } catch {
            // Process already exited.
          }
          await exitPromise;
        }
      })();
      return killPromise;
    },
  };
  liveReferenceWorkers.add(handle);
  return handle;
}

function acquireReferenceWorker(
  envKey: string,
  workerEnv: NodeJS.ProcessEnv,
): ReferenceWorkerHandle {
  const list = referenceIdleWorkers.get(envKey);
  while (list && list.length > 0) {
    const candidate = list.pop()!;
    if (list.length === 0) referenceIdleWorkers.delete(envKey);
    if (!candidate.exited && candidate.child.connected) {
      return candidate;
    }
    void candidate.kill().catch(() => {});
  }
  return spawnReferenceWorker(envKey, workerEnv);
}

function referenceUsesProcessMemoryRateLimit(
  config: ReferenceProfile,
): boolean {
  const options = config.options as Record<string, unknown>;
  const rateLimit = isRecord(options.rateLimit) ? options.rateLimit : undefined;
  const enabled = rateLimit?.enabled ?? (config.nodeEnv === "production");
  const storage = rateLimit?.storage ?? "memory";
  return enabled === true && storage === "memory";
}

async function releaseReferenceWorker(
  handle: ReferenceWorkerHandle,
): Promise<void> {
  if (
    handle.exited ||
    !handle.poolable ||
    closingReferencePool ||
    process.env.BLOODY_REFERENCE_POOL === "0"
  ) {
    await handle.kill().catch(() => {});
    return;
  }
  try {
    await handle.reset();
  } catch {
    await handle.kill().catch(() => {});
    return;
  }
  if (handle.exited || closingReferencePool) {
    await handle.kill().catch(() => {});
    return;
  }
  let totalIdle = 0;
  for (const idle of referenceIdleWorkers.values()) {
    totalIdle += idle.length;
  }
  while (totalIdle >= REFERENCE_POOL_MAX_IDLE) {
    let evicted: ReferenceWorkerHandle | undefined;
    for (const [key, idle] of referenceIdleWorkers) {
      if (key !== handle.envKey && idle.length > 0) {
        evicted = idle.shift();
        if (idle.length === 0) referenceIdleWorkers.delete(key);
        break;
      }
    }
    if (!evicted) {
      await handle.kill().catch(() => {});
      return;
    }
    totalIdle -= 1;
    await evicted.kill().catch(() => {});
  }
  const list = referenceIdleWorkers.get(handle.envKey) ?? [];
  list.push(handle);
  referenceIdleWorkers.set(handle.envKey, list);
}

export async function pruneCustomEnvReferenceWorkers(): Promise<void> {
  const toKill: ReferenceWorkerHandle[] = [];
  for (const [envKey, idle] of [...referenceIdleWorkers]) {
    const [, extraCa = "", dnsResolver = ""] = envKey.split("\u0000");
    if (extraCa.length > 0 || dnsResolver.length > 0) {
      toKill.push(...idle);
      referenceIdleWorkers.delete(envKey);
    }
  }
  if (toKill.length === 0) return;
  await Promise.allSettled(toKill.map((handle) => handle.kill()));
}

export async function closeReferencePool(): Promise<void> {
  closingReferencePool = true;
  const handles = [...liveReferenceWorkers].reverse();
  referenceIdleWorkers.clear();
  const results = await Promise.allSettled(handles.map((handle) => handle.kill()));
  closingReferencePool = false;
  const errors = results
    .filter((res): res is PromiseRejectedResult => res.status === "rejected")
    .map((res) => res.reason);
  if (errors.length > 0) {
    const message = errors
      .map((error) => (error instanceof Error ? error.message : String(error)))
      .join("; ");
    throw new Error(`Reference worker pool teardown failed: ${message}`);
  }
}

export async function startReference(
  profile: Profile,
  url: string,
): Promise<Peer> {
  assertLoopbackPostgresUrl(url);
  const cloneRoot = await pinnedCloneRoot();
  const config = referenceProfile(profile);
  const workerEnv = referenceWorkerEnv(config);
  const envKey = referenceEnvKey(workerEnv);
  const secrets = redactionSecrets(url, profile);
  const redact = (text: string): string => redactSecrets(text, secrets);
  const handle = acquireReferenceWorker(envKey, workerEnv);
  handle.redact = redact;
  const usesStatefulPopupWarning =
    config.oauthPopup !== undefined &&
    config.oauthPopup.enabled !== false &&
    config.bearer === undefined;
  handle.poolable =
    !referenceUsesProcessMemoryRateLimit(config) && !usesStatefulPopupWarning;

  let peerRef: Peer | null = null;
  let closePromise: Promise<void> | null = null;
  const peer: Peer = {
    url: "",
    async direct(operation, input) {
      return await handle.direct(operation, input);
    },
    onEffect(listener) {
      if (typeof listener !== "function") {
        throw new TypeError("effect listener must be a function");
      }
      handle.effectListeners.add(listener);
      return () => {
        handle.effectListeners.delete(listener);
      };
    },
    async close() {
      if (closePromise) return closePromise;
      closePromise = (async () => {
        handle.effectListeners.clear();
        handle.rejectPending(new Error("Reference peer is closed"));
        if (peerRef) livePeers.delete(peerRef);
        await releaseReferenceWorker(handle);
      })();
      return closePromise;
    },
  };

  try {
    const localUrl = await handle.init(
      config,
      url,
      cloneRoot,
      serializedWorkerEnv(workerEnv),
    );
    peer.url = localUrl;
  } catch (error) {
    handle.effectListeners.clear();
    await handle.kill().catch(() => {});
    if (error instanceof Error) throw error;
    throw new Error(String(error));
  }
  peerRef = peer;
  livePeers.add(peer);
  currentResourceOwner()?.peers.add(peer);
  return peer;
}
type WorkerConfig = {
  profile: ReferenceProfile;
  databaseUrl: string;
  cloneRoot: string;
};

type ReferenceEnvelopeKey =
  | string
  | {
      keys: Map<number, string>;
      currentVersion: number;
      legacySecret?: string;
    };

type ReferenceEnvelopeCrypto = {
  symmetricEncrypt(options: { key: unknown; data: string }): Promise<string>;
  symmetricDecrypt(options: { key: unknown; data: string }): Promise<string>;
};

type ReferenceCryptoModule = ReferenceEnvelopeCrypto & {
  signJWT(
    payload: Record<string, unknown>,
    secret: string,
    expiresIn?: number,
  ): Promise<string>;
  verifyJWT(
    token: string,
    secret: string,
  ): Promise<Record<string, unknown> | null>;
  symmetricEncodeJWT(
    payload: Record<string, unknown>,
    secret: unknown,
    salt: string,
    expiresIn?: number,
  ): Promise<string>;
  symmetricDecodeJWT(
    token: string,
    secret: unknown,
    salt: string,
  ): Promise<Record<string, unknown> | null>;
};

type ReferenceCookiesModule = {
  getCookies(options: Record<string, unknown>): {
    accountData: { name: string; attributes: Record<string, unknown> };
    sessionData: { name: string; attributes: Record<string, unknown> };
  };
  decodeCookieCache(
    ctx: Record<string, unknown>,
    value: string,
  ): Promise<{ session: Record<string, unknown>; expiresAt: number } | null>;
  setAccountCookie(
    ctx: Record<string, unknown>,
    accountData: Record<string, unknown>,
  ): Promise<void>;
  getAccountCookie(ctx: Record<string, unknown>): Promise<unknown>;
};

type ReferenceBetterCallModule = {
  serializeCookie(
    name: string,
    value: string,
    options: Record<string, unknown>,
  ): string;
  parseCookies(header: string): Map<string, string>;
};

type ReferenceJoseModule = {
  SignJWT: new (payload: Record<string, unknown>) => {
    setProtectedHeader(header: Record<string, unknown>): {
      sign(key: Uint8Array): Promise<string>;
    };
  };
  jwtVerify(
    token: string,
    key: Uint8Array,
    options?: Record<string, unknown>,
  ): Promise<{ payload: Record<string, unknown> }>;
  jwtDecrypt(
    token: string,
    key: Uint8Array,
    options?: Record<string, unknown>,
  ): Promise<{ payload: Record<string, unknown> }>;
  decodeProtectedHeader(token: string): Record<string, unknown>;
  calculateJwkThumbprint(
    jwk: Record<string, unknown>,
    hash?: string,
  ): Promise<string>;
  base64url: { encode(bytes: Uint8Array): string };
  importJWK(jwk: Record<string, unknown>, alg?: string): Promise<unknown>;
  compactVerify(
    token: string,
    key: unknown,
    options?: Record<string, unknown>,
  ): Promise<{ payload: Uint8Array; protectedHeader: Record<string, unknown> }>;
};

type ReferencePurposeCrypto = {
  derivePurposeKey(secret: unknown, purpose: string): unknown;
};

const ENVELOPE_PURPOSES = new Set([
  "oauth-state-cookie",
  "oauth-proxy-state",
  "oauth-proxy-package",
  "oauth-proxy-profile",
  "oauth-link-session-token",
]);

const MAX_ENVELOPE_LENGTH = 2_097_264;
const MAX_ENVELOPE_HEX_LENGTH = 2_097_232;
const MIN_MANAGED_HEX_LENGTH = 80;
const U64_MAX = 18_446_744_073_709_551_615n;
const BETTER_AUTH_DEFAULT_SECRET =
  "better-auth-secret-12345678901234567890";

function referenceEnvelopeKey(
  keys: ReferenceProfile["keys"],
): ReferenceEnvelopeKey {
  if (keys.version === undefined) {
    return keys.secret;
  }
  const map = new Map<number, string>();
  map.set(keys.version, keys.secret);
  for (const entry of keys.previous ?? []) {
    map.set(entry.version, entry.secret);
  }
  const config: {
    keys: Map<number, string>;
    currentVersion: number;
    legacySecret?: string;
  } = {
    keys: map,
    currentVersion: keys.version,
  };
  if (
    keys.legacySecret !== undefined &&
    keys.legacySecret !== BETTER_AUTH_DEFAULT_SECRET
  ) {
    config.legacySecret = keys.legacySecret;
  }
  return config;
}

function envelopeFixtureError(name: string): Error {
  const messages: Record<string, string> = {
    invalid_envelope_input: "invalid envelope input",
    invalid_envelope: "invalid sealed value",
    unknown_key_version: "sealed value uses an unknown key version",
    missing_legacy_secret:
      "legacy sealed value has no configured legacy secret",
    envelope_authentication_failed: "sealed value authentication failed",
    invalid_purpose: "unsupported encryption purpose",
    envelope_operation_failed: "envelope operation failed",
  };
  const error = new Error(messages[name] ?? "envelope operation failed");
  error.name = name;
  return error;
}

function envelopeInputString(
  input: Record<string, unknown>,
  key: string,
): string {
  const value = input[key];
  if (typeof value !== "string") {
    const error = new Error(`envelope field ${key} must be a string`);
    error.name = "Error";
    throw error;
  }
  return value;
}

function validManagedHex(value: string): boolean {
  return (
    value.length >= MIN_MANAGED_HEX_LENGTH &&
    value.length <= MAX_ENVELOPE_HEX_LENGTH &&
    value.length % 2 === 0 &&
    /^[0-9a-fA-F]+$/.test(value)
  );
}

function strictEnvelopeVersion(
  value: string,
): { version: number; ciphertext: string } | "invalid" {
  const rest = value.slice("$ba$".length);
  const separator = rest.indexOf("$");
  if (separator < 0) return "invalid";
  const versionText = rest.slice(0, separator);
  if (
    versionText.length === 0 ||
    versionText.length > 20 ||
    !/^[0-9]+$/.test(versionText)
  ) {
    return "invalid";
  }
  let versionValue: bigint;
  try {
    versionValue = BigInt(versionText);
  } catch {
    return "invalid";
  }
  if (versionValue > U64_MAX) return "invalid";
  return {
    version: Number(versionValue),
    ciphertext: rest.slice(separator + 1),
  };
}

async function openReferenceEnvelope(
  keyConfig: ReferenceEnvelopeKey,
  value: string,
  crypto: ReferenceEnvelopeCrypto,
): Promise<string> {
  if (value.length === 0 || value.length > MAX_ENVELOPE_LENGTH) {
    throw envelopeFixtureError("invalid_envelope");
  }
  if (value.startsWith("$ba$")) {
    if (typeof keyConfig === "string") {
      throw envelopeFixtureError("invalid_envelope");
    }
    const envelope = strictEnvelopeVersion(value);
    if (envelope === "invalid") {
      throw envelopeFixtureError("invalid_envelope");
    }
    if (!validManagedHex(envelope.ciphertext)) {
      throw envelopeFixtureError("invalid_envelope");
    }
    if (!keyConfig.keys.has(envelope.version)) {
      throw envelopeFixtureError("unknown_key_version");
    }
    try {
      return await crypto.symmetricDecrypt({ key: keyConfig, data: value });
    } catch {
      throw envelopeFixtureError("envelope_authentication_failed");
    }
  }
  if (typeof keyConfig === "string") {
    if (!validManagedHex(value)) {
      throw envelopeFixtureError("invalid_envelope");
    }
    try {
      return await crypto.symmetricDecrypt({ key: keyConfig, data: value });
    } catch {
      throw envelopeFixtureError("envelope_authentication_failed");
    }
  }
  if (!keyConfig.legacySecret) {
    throw envelopeFixtureError("missing_legacy_secret");
  }
  if (!validManagedHex(value)) {
    throw envelopeFixtureError("invalid_envelope");
  }
  try {
    return await crypto.symmetricDecrypt({ key: keyConfig, data: value });
  } catch {
    throw envelopeFixtureError("envelope_authentication_failed");
  }
}

async function runEnvelopeDirect(
  profile: ReferenceProfile,
  operation: string,
  input: Record<string, unknown>,
  crypto: ReferenceEnvelopeCrypto,
  purposeCrypto: ReferencePurposeCrypto,
): Promise<unknown> {
  const keyConfig = referenceEnvelopeKey(profile.keys);
  if (operation === "seal") {
    const plain = envelopeInputString(input, "plain");
    try {
      return await crypto.symmetricEncrypt({ key: keyConfig, data: plain });
    } catch {
      throw envelopeFixtureError("envelope_operation_failed");
    }
  }
  if (operation === "openSealed") {
    const value = envelopeInputString(input, "value");
    return await openReferenceEnvelope(keyConfig, value, crypto);
  }
  if (operation === "sealPurpose" || operation === "openPurpose") {
    const purpose = envelopeInputString(input, "purpose");
    if (!ENVELOPE_PURPOSES.has(purpose)) {
      throw envelopeFixtureError("invalid_purpose");
    }
    const derived = purposeCrypto.derivePurposeKey(
      keyConfig,
      purpose,
    ) as ReferenceEnvelopeKey;
    if (operation === "sealPurpose") {
      const plain = envelopeInputString(input, "plain");
      try {
        return await crypto.symmetricEncrypt({ key: derived, data: plain });
      } catch {
        throw envelopeFixtureError("envelope_operation_failed");
      }
    }
    const value = envelopeInputString(input, "value");
    return await openReferenceEnvelope(derived, value, crypto);
  }
  throw new Error(`Unknown direct operation: ${operation}`);
}

type ReferenceVerificationRow = Record<string, unknown>;

type ReferenceInternalAdapter = {
  createVerificationValue(
    data: Record<string, unknown>,
  ): Promise<ReferenceVerificationRow | null>;
  findVerificationValue(
    identifier: string,
  ): Promise<ReferenceVerificationRow | null>;
  consumeVerificationValue(
    identifier: string,
  ): Promise<ReferenceVerificationRow | null>;
  updateVerificationByIdentifier(
    identifier: string,
    data: Record<string, unknown>,
  ): Promise<ReferenceVerificationRow | null>;
};

function isoTimestampValue(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "string") {
    const parsed = new Date(value);
    return Number.isFinite(parsed.getTime()) ? parsed.toISOString() : "";
  }
  return "";
}

function sanitizeVerificationRow(
  row: ReferenceVerificationRow,
): {
  id: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
} {
  return {
    id: typeof row.id === "string" ? row.id : String(row.id ?? ""),
    expiresAt: isoTimestampValue(row.expiresAt),
    createdAt: isoTimestampValue(row.createdAt),
    updatedAt: isoTimestampValue(row.updatedAt),
  };
}

function verificationView(
  row: ReferenceVerificationRow | null,
): ReturnType<typeof sanitizeVerificationRow> | null {
  return row ? sanitizeVerificationRow(row) : null;
}

function requiredVerificationString(
  input: Record<string, unknown>,
  key: string,
): string {
  const value = input[key];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`verification requires string field ${key}`);
  }
  return value;
}

function optionalVerificationDate(
  input: Record<string, unknown>,
  key: string,
): Date | undefined {
  if (
    !Object.prototype.hasOwnProperty.call(input, key) ||
    input[key] === undefined ||
    input[key] === null
  ) {
    return undefined;
  }
  const value = input[key];
  if (typeof value !== "string") {
    throw new Error(`verification field ${key} must be a string`);
  }
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime())) {
    throw new Error(`verification field ${key} must be a valid date`);
  }
  return parsed;
}

function verificationHookData(row: unknown): {
  verification: ReturnType<typeof sanitizeVerificationRow>;
} {
  return {
    verification: sanitizeVerificationRow(isRecord(row) ? row : {}),
  };
}

const JWE_HKDF_INFO = Buffer.from(
  "BetterAuth.js Generated Encryption Key",
  "ascii",
);
const JOSE_DEFAULT_SALT = "better-auth-session";
const MAX_JOSE_SALT_BYTES = 1024;
const JOSE_ERROR_MESSAGES: Record<string, string> = {
  invalid_key_ring: "invalid key ring",
  invalid_jwt: "invalid JWT",
  invalid_jwe: "invalid JWE",
  invalid_claims: "invalid claims",
  invalid_jose_salt: "invalid JOSE salt",
  unsupported_jose_algorithm: "unsupported JOSE algorithm",
  jwt_authentication_failed: "JWT authentication failed",
  jwe_authentication_failed: "JWE authentication failed",
  jwe_key_derivation_failed: "JWE key derivation failed",
  jose_random_unavailable: "secure randomness unavailable",
};

function joseReferenceError(code: string): Error {
  const error = new Error(JOSE_ERROR_MESSAGES[code] ?? "JOSE operation failed");
  error.name = code;
  return error;
}

function joseInputString(
  input: Record<string, unknown>,
  key: string,
  required: boolean,
): string | undefined {
  if (!Object.prototype.hasOwnProperty.call(input, key) || input[key] === undefined) {
    if (required) {
      const error = new Error(`jose requires field ${key}`);
      error.name = "Error";
      throw error;
    }
    return undefined;
  }
  const value = input[key];
  if (value === null && !required) return undefined;
  if (typeof value !== "string") {
    const error = new Error(`jose field ${key} must be a string`);
    error.name = "Error";
    throw error;
  }
  return value;
}

function joseInputClaims(input: Record<string, unknown>): string {
  if (!Object.prototype.hasOwnProperty.call(input, "claims") || input.claims === undefined) {
    const error = new Error("jose requires field claims");
    error.name = "Error";
    throw error;
  }
  const value = input.claims;
  if (typeof value === "string") return value;
  if (isRecord(value)) return JSON.stringify(value);
  const error = new Error("jose field claims must be a string or object");
  error.name = "Error";
  throw error;
}

function joseParseClaimsObject(claimsText: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(claimsText);
  } catch {
    throw joseReferenceError("invalid_claims");
  }
  if (!isRecord(parsed)) throw joseReferenceError("invalid_claims");
  return parsed;
}

function joseInputSecret(
  profile: ReferenceProfile,
  input: Record<string, unknown>,
): string {
  const override = joseInputString(input, "secret", false);
  if (override !== undefined) {
    if (override.length === 0) throw joseReferenceError("invalid_key_ring");
    return override;
  }
  return profile.keys.secret;
}

function joseInputSalt(input: Record<string, unknown>): string {
  const value = joseInputString(input, "salt", false);
  const salt = value ?? JOSE_DEFAULT_SALT;
  if (salt.length === 0 || Buffer.byteLength(salt, "utf8") > MAX_JOSE_SALT_BYTES) {
    throw joseReferenceError("invalid_jose_salt");
  }
  return salt;
}

function joseKeyCandidates(
  keys: ReferenceProfile["keys"],
): string[] {
  if (keys.version === undefined) return [keys.secret];
  const values: string[] = [keys.secret];
  for (const entry of keys.previous ?? []) {
    values.push(entry.secret);
  }
  if (
    keys.legacySecret !== undefined &&
    keys.legacySecret !== BETTER_AUTH_DEFAULT_SECRET &&
    !values.includes(keys.legacySecret)
  ) {
    values.push(keys.legacySecret);
  }
  return values;
}

function deriveJoseEncryptionSecret(secret: string, salt: string): Buffer {
  return Buffer.from(
    hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.from(salt, "utf8"),
      JWE_HKDF_INFO,
      64,
    ),
  );
}

async function joseLegacyGcmDecode(
  profile: ReferenceProfile,
  token: string,
  salt: string,
  jose: ReferenceJoseModule,
): Promise<Record<string, unknown> | null> {
  let header: Record<string, unknown>;
  try {
    header = jose.decodeProtectedHeader(token);
  } catch {
    return null;
  }
  if (header.alg !== "dir" || header.enc !== "A256GCM") return null;
  const hasKid = header.kid !== undefined;
  const candidates = joseKeyCandidates(profile.keys);
  const opts = {
    clockTolerance: 15,
    keyManagementAlgorithms: ["dir"],
    contentEncryptionAlgorithms: ["A256GCM"],
  };
  if (hasKid) {
    if (typeof header.kid !== "string") return null;
    for (const secret of candidates) {
      const derived = deriveJoseEncryptionSecret(secret, salt);
      const thumbprint = await jose.calculateJwkThumbprint(
        { kty: "oct", k: jose.base64url.encode(derived) },
        "sha256",
      );
      if (thumbprint === header.kid) {
        try {
          const decrypted = await jose.jwtDecrypt(
            token,
            new Uint8Array(derived.subarray(0, 32)),
            opts,
          );
          return decrypted.payload;
        } catch {
          return null;
        }
      }
    }
    return null;
  }
  for (const secret of candidates) {
    const derived = deriveJoseEncryptionSecret(secret, salt);
    try {
      const decrypted = await jose.jwtDecrypt(
        token,
        new Uint8Array(derived.subarray(0, 32)),
        opts,
      );
      return decrypted.payload;
    } catch {
      continue;
    }
  }
  return null;
}

function referenceErrorLocation(error: Record<string, unknown>): string | undefined {
  const headers = error.headers;
  if (headers instanceof Headers) {
    return headers.get("location") ?? headers.get("Location") ?? undefined;
  }
  if (isRecord(headers)) {
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() === "location" && typeof value === "string") {
        return value;
      }
    }
  }
  return undefined;
}

async function runReferenceEmailDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const callbackURL =
    typeof input.callbackURL === "string" ? input.callbackURL : undefined;
  let methodName: string;
  let args: Record<string, unknown>;
  if (operation === "email.direct.send") {
    if (typeof input.email !== "string") {
      throw new Error("email direct send requires email");
    }
    methodName = "sendVerificationEmail";
    args = {
      body: {
        email: input.email,
        ...(callbackURL !== undefined ? { callbackURL } : {}),
      },
      headers,
    };
  } else if (operation === "email.direct.verify") {
    if (typeof input.token !== "string") {
      throw new Error("email direct verify requires token");
    }
    methodName = "verifyEmail";
    args = {
      query: {
        token: input.token,
        ...(callbackURL !== undefined ? { callbackURL } : {}),
      },
      headers,
    };
  } else if (operation === "email.direct.change") {
    if (typeof input.newEmail !== "string") {
      throw new Error("email direct change requires newEmail");
    }
    methodName = "changeEmail";
    args = {
      body: {
        newEmail: input.newEmail,
        ...(callbackURL !== undefined ? { callbackURL } : {}),
      },
      headers,
    };
  } else {
    throw new Error(`Unknown direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Unknown direct operation: ${methodName}`);
  }
  try {
    const value = await (
      method as (input: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    return { ok: true, value: value === undefined ? null : value };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number"
        ? error.statusCode
        : error.status === "FOUND"
          ? 302
          : undefined;
    if (statusCode === undefined) throw error;
    if (statusCode >= 300 && statusCode < 400) {
      const location = referenceErrorLocation(error);
      if (location !== undefined) {
        return { ok: true, redirect: true, location };
      }
    }
    const body = isRecord(error.body) ? error.body : {};
    const code = typeof body.code === "string" ? body.code : "";
    const message =
      typeof body.message === "string"
        ? body.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return { ok: false, status: statusCode, code, message };
  }
}

async function runReferenceUserDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  let methodName: string;
  let args: Record<string, unknown>;
  const directBody = Object.prototype.hasOwnProperty.call(input, "body")
    ? input.body
    : {};
  const parseAdditionalJson = (): Record<string, unknown> => {
    if (typeof input.additionalJson !== "string") return {};
    const parsed = JSON.parse(input.additionalJson) as unknown;
    if (!isRecord(parsed)) {
      throw new Error("additionalJson must be an object");
    }
    return parsed;
  };
  if (operation === "user.direct.update") {
    methodName = "updateUser";
    args = {
      body: directBody,
      headers,
    };
  } else if (operation === "user.direct.updateSession") {
    methodName = "updateSession";
    args = {
      body: directBody,
      headers,
    };
  } else if (operation === "user.direct.delete") {
    methodName = "deleteUser";
    args = {
      body: directBody,
      headers,
    };
  } else if (operation === "user.direct.deleteCallback") {
    methodName = "deleteUserCallback";
    args = {
      query: isRecord(input.query) ? input.query : {},
      headers,
    };
  } else if (operation === "user.facade.update") {
    const body: Record<string, unknown> = {};
    if (typeof input.name === "string") body.name = input.name;
    if (typeof input.image === "string") body.image = input.image;
    if (input.clearImage === true) body.image = null;
    if (typeof input.additionalJson === "string") {
      Object.assign(body, parseAdditionalJson());
    }
    methodName = "updateUser";
    args = { body, headers };
  } else if (operation === "user.facade.updateSession") {
    methodName = "updateSession";
    args = { body: parseAdditionalJson(), headers };
  } else if (operation === "user.facade.deleteCallback") {
    methodName = "deleteUserCallback";
    args = {
      query: isRecord(input.query) ? input.query : {},
      headers,
    };
  } else {
    throw new Error(`Unknown direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Unknown direct operation: ${methodName}`);
  }
  const includeHeaders = input.returnHeaders === true;
  if (includeHeaders) args.returnHeaders = true;
  const referenceSetCookiePairs = (value: unknown): Array<[string, string]> => {
    if (!(value instanceof Headers)) return [];
    const pairs: Array<[string, string]> = [];
    const getSetCookie = (value as Headers & { getSetCookie?: () => string[] })
      .getSetCookie;
    if (typeof getSetCookie === "function") {
      for (const cookie of getSetCookie.call(value)) {
        pairs.push(["set-cookie", cookie]);
      }
    } else {
      const combined = value.get("set-cookie");
      if (combined) pairs.push(["set-cookie", combined]);
    }
    return pairs;
  };
  try {
    const raw = await (
      method as (input: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    if (includeHeaders && isRecord(raw) && "response" in raw) {
      const responseValue =
        raw.response === undefined ? null : raw.response;
      return {
        ok: true,
        value: responseValue,
        headers: referenceSetCookiePairs(raw.headers),
      };
    }
    const value = raw;
    return { ok: true, value: value === undefined ? null : value };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number"
        ? error.statusCode
        : error.status === "FOUND"
          ? 302
          : undefined;
    if (statusCode === undefined) throw error;
    if (statusCode >= 300 && statusCode < 400) {
      const location = referenceErrorLocation(error);
      if (location !== undefined) {
        return { ok: true, redirect: true, location };
      }
    }
    const body = isRecord(error.body) ? error.body : {};
    const code = typeof body.code === "string" ? body.code : "";
    const message =
      typeof body.message === "string"
        ? body.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return { ok: false, status: statusCode, code, message };
  }
}

async function runReferenceResetDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const headers = new Headers();
  let methodName: string;
  let args: Record<string, unknown>;
  if (operation === "reset.direct.request") {
    if (typeof input.email !== "string") {
      throw new Error("reset direct request requires email");
    }
    const redirectTo =
      typeof input.redirectTo === "string" ? input.redirectTo : undefined;
    methodName = "requestPasswordReset";
    args = {
      body: {
        email: input.email,
        ...(redirectTo !== undefined ? { redirectTo } : {}),
      },
      headers,
    };
  } else if (operation === "reset.direct.callback") {
    const token = typeof input.token === "string" ? input.token : "";
    const callbackURL =
      typeof input.callbackURL === "string" ? input.callbackURL : "";
    methodName = "requestPasswordResetCallback";
    args = {
      params: { token },
      query: { callbackURL },
      headers,
    };
  } else if (operation === "reset.direct.password") {
    if (typeof input.newPassword !== "string") {
      throw new Error("reset direct password requires newPassword");
    }
    const token = typeof input.token === "string" ? input.token : undefined;
    methodName = "resetPassword";
    args = {
      body: {
        newPassword: input.newPassword,
        ...(token !== undefined ? { token } : {}),
      },
      headers,
    };
  } else {
    throw new Error(`Unknown direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Unknown direct operation: ${methodName}`);
  }
  try {
    const value = await (
      method as (input: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    return {
      ok: true,
      value: value === undefined ? null : value,
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number"
        ? error.statusCode
        : error.status === "FOUND"
          ? 302
          : undefined;
    if (statusCode === undefined) throw error;
    if (statusCode >= 300 && statusCode < 400) {
      const location = referenceErrorLocation(error);
      if (location !== undefined) {
        return { ok: true, redirect: true, location };
      }
    }
    const body = isRecord(error.body) ? error.body : {};
    const code = typeof body.code === "string" ? body.code : "";
    const message =
      typeof body.message === "string"
        ? body.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return { ok: false, status: statusCode, code, message };
  }
}

async function runReferenceCredentialDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
  fixtureCookie: string | undefined,
): Promise<unknown> {
  let cookie: string | undefined;
  if (Object.prototype.hasOwnProperty.call(input, "cookie")) {
    cookie =
      typeof input.cookie === "string" && input.cookie.length > 0
        ? input.cookie
        : undefined;
  } else {
    cookie = fixtureCookie;
  }
  const headers = new Headers();
  if (cookie !== undefined) headers.set("cookie", cookie);
  let body: unknown;
  if (Object.prototype.hasOwnProperty.call(input, "body")) {
    body = input.body;
  } else {
    const { cookie: _cookie, ...rest } = input;
    body = rest;
  }
  const method = authApi[operation];
  if (typeof method !== "function") {
    throw new Error(`Unknown direct operation: ${operation}`);
  }
  try {
    const value = await (
      method as (input: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, { body, headers });
    return value === undefined ? null : value;
  } catch (error) {
    if (!isRecord(error)) {
      return { error: { status: 500, code: "", message: "" } };
    }
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : undefined;
    if (statusCode === undefined) {
      // Non-APIError throws (for example malformed stored password records)
      // surface as an empty sanitized 500, matching better-call's router.
      return { error: { status: 500, code: "", message: "" } };
    }
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return { error: { status: statusCode, code, message } };
  }
}

async function runReferenceJoseDirect(
  profile: ReferenceProfile,
  operation: string,
  input: Record<string, unknown>,
  crypto: ReferenceCryptoModule,
  jose: ReferenceJoseModule,
): Promise<unknown> {
  if (operation === "jwtSign") {
    const claimsText = joseInputClaims(input);
    const payload = joseParseClaimsObject(claimsText);
    const secret = joseInputSecret(profile, input);
    try {
      const jwt = await new jose.SignJWT(payload)
        .setProtectedHeader({ alg: "HS256" })
        .sign(new TextEncoder().encode(secret));
      return jwt;
    } catch {
      throw joseReferenceError("invalid_claims");
    }
  }
  if (operation === "jwtVerify") {
    const token = joseInputString(input, "token", true) ?? "";
    const secret = joseInputSecret(profile, input);
    try {
      const verified = await jose.jwtVerify(
        token,
        new TextEncoder().encode(secret),
        { algorithms: ["HS256"] },
      );
      return JSON.stringify(verified.payload);
    } catch {
      return null;
    }
  }

  if (operation === "jose.rs256Verify") {
    const token = joseInputString(input, "token", true) ?? "";
    const keysText = joseInputString(input, "keys", true) ?? "";
    try {
      const header = jose.decodeProtectedHeader(token);
      if (header.alg !== "RS256") {
        return { ok: false, code: "unsupported_jose_algorithm" };
      }
      const parsedKeys: unknown = JSON.parse(keysText);
      if (!isRecord(parsedKeys) || !Array.isArray(parsedKeys.keys)) {
        return { ok: false, code: "invalid_jwks" };
      }
      const kid = typeof header.kid === "string" ? header.kid : undefined;
      const candidates = parsedKeys.keys.filter(
        (entry): entry is Record<string, unknown> =>
          isRecord(entry) &&
          entry.kty === "RSA" &&
          (entry.alg === undefined || entry.alg === "RS256") &&
          (entry.use === undefined || entry.use === "sig") &&
          (kid === undefined || entry.kid === kid),
      );
      if (candidates.length === 0) {
        return { ok: false, code: "invalid_jwks" };
      }
      for (const jwk of candidates) {
        try {
          const key = await jose.importJWK(jwk, "RS256");
          const verified = await jose.compactVerify(token, key, {
            algorithms: ["RS256"],
          });
          const payloadText = new TextDecoder().decode(verified.payload);
          const claims: unknown = JSON.parse(payloadText);
          return { ok: true, claims };
        } catch {
          continue;
        }
      }
      return { ok: false, code: "invalid_signature" };
    } catch {
      return { ok: false, code: "invalid_jwt" };
    }
  }
  if (operation === "jweEncode") {
    const claimsText = joseInputClaims(input);
    const payload = joseParseClaimsObject(claimsText);
    const salt = joseInputSalt(input);
    const keyConfig = referenceEnvelopeKey(profile.keys);
    try {
      return await crypto.symmetricEncodeJWT(payload, keyConfig, salt, 3600);
    } catch {
      throw joseReferenceError("invalid_claims");
    }
  }
  if (operation === "jweDecode") {
    const token = joseInputString(input, "token", true) ?? "";
    const salt = joseInputSalt(input);
    if (token.length === 0) return null;
    let header: Record<string, unknown>;
    try {
      header = jose.decodeProtectedHeader(token);
    } catch {
      return null;
    }
    if (header.enc === "A256GCM") {
      try {
        const payload = await joseLegacyGcmDecode(
          profile,
          token,
          salt,
          jose,
        );
        return payload ? JSON.stringify(payload) : null;
      } catch {
        return null;
      }
    }
    try {
      const keyConfig = referenceEnvelopeKey(profile.keys);
      const payload = await crypto.symmetricDecodeJWT(token, keyConfig, salt);
      return payload ? JSON.stringify(payload) : null;
    } catch {
      return null;
    }
  }
  throw new Error(`Unknown direct operation: ${operation}`);
}

function referenceCookieContext(
  profile: ReferenceProfile,
  cookiesModule: ReferenceCookiesModule,
  betterCall: ReferenceBetterCallModule,
  cookieHeader: string | undefined,
  outHeaders: string[] | null,
): {
  ctx: Record<string, unknown>;
  options: Record<string, unknown>;
  authCookies: ReturnType<ReferenceCookiesModule["getCookies"]>;
} {
  const options = referenceAuthOptions(profile, {});
  const authCookies = cookiesModule.getCookies(options);
  const headers = new Headers();
  if (cookieHeader !== undefined && cookieHeader.length > 0) {
    headers.set("cookie", cookieHeader);
  }
  const ctx: Record<string, unknown> = {
    headers,
    context: {
      options,
      authCookies,
      secretConfig: referenceEnvelopeKey(profile.keys),
      secret: profile.keys.secret,
      logger: { warn() {}, debug() {}, error() {} },
    },
    getCookie(name: string): string | null {
      const parsed = betterCall.parseCookies(headers.get("cookie") ?? "");
      return parsed.get(name) ?? null;
    },
  };
  if (outHeaders !== null) {
    ctx.setCookie = (
      name: string,
      value: string,
      attributes: Record<string, unknown>,
    ): string => {
      const serialized = betterCall.serializeCookie(name, value, attributes);
      outHeaders.push(serialized);
      return serialized;
    };
  }
  return { ctx, options, authCookies };
}

async function runReferenceSessionCacheDirect(
  profile: ReferenceProfile,
  operation: string,
  input: Record<string, unknown>,
  cookiesModule: ReferenceCookiesModule,
  betterCall: ReferenceBetterCallModule,
): Promise<unknown> {
  if (operation === "sessionCache.decode") {
    const value = joseInputString(input, "value", true) ?? "";
    const options = referenceAuthOptions(profile, {});
    const decoded = await cookiesModule.decodeCookieCache(
      {
        context: {
          options,
          secretConfig: referenceEnvelopeKey(profile.keys),
          secret: profile.keys.secret,
          sessionConfig: {},
        },
      },
      value,
    );
    if (!decoded) return null;
    const payload = decoded.session as Record<string, unknown>;
    return {
      session: payload.session,
      user: payload.user,
      expiresAt: decoded.expiresAt,
      version: payload.version,
    };
  }
  if (operation === "accountCookie.set") {
    if (!isRecord(input.data)) {
      throw new Error("accountCookie.set requires data");
    }
    const cookie = joseInputString(input, "cookie", false);
    const outHeaders: string[] = [];
    const { ctx } = referenceCookieContext(
      profile,
      cookiesModule,
      betterCall,
      cookie,
      outHeaders,
    );
    await cookiesModule.setAccountCookie(ctx, input.data);
    return { headers: outHeaders };
  }
  if (operation === "accountCookie.get") {
    const cookie = joseInputString(input, "cookie", true) ?? "";
    const { ctx } = referenceCookieContext(
      profile,
      cookiesModule,
      betterCall,
      cookie,
      null,
    );
    const account = await cookiesModule.getAccountCookie(ctx);
    return account ?? null;
  }
  throw new Error(`Unknown direct operation: ${operation}`);
}

function referenceHeaderPairs(headers: unknown): Array<[string, string]> {
  if (!(headers instanceof Headers)) {
    if (!isRecord(headers)) return [];
    const pairs: Array<[string, string]> = [];
    for (const [name, value] of Object.entries(headers)) {
      if (typeof value === "string") {
        pairs.push([name.toLowerCase(), value]);
      } else if (Array.isArray(value)) {
        for (const entry of value) {
          if (typeof entry === "string") {
            pairs.push([name.toLowerCase(), entry]);
          }
        }
      }
    }
    return pairs;
  }
  const pairs: Array<[string, string]> = [];
  const getSetCookie = (headers as Headers & { getSetCookie?: () => string[] })
    .getSetCookie;
  for (const [name, value] of headers.entries()) {
    if (name.toLowerCase() === "set-cookie") continue;
    pairs.push([name.toLowerCase(), value]);
  }
  if (typeof getSetCookie === "function") {
    for (const cookie of getSetCookie.call(headers)) {
      pairs.push(["set-cookie", cookie]);
    }
  } else {
    const combined = headers.get("set-cookie");
    if (combined) pairs.push(["set-cookie", combined]);
  }
  return pairs;
}

function referenceOAuthEnvelope(
  raw: unknown,
  includeHeaders: boolean,
): unknown {
  if (includeHeaders && isRecord(raw) && "response" in raw) {
    return {
      ok: true,
      value: raw.response === undefined ? null : raw.response,
      headers: referenceHeaderPairs(raw.headers),
    };
  }
  return { ok: true, value: raw === undefined ? null : raw };
}

function referenceOAuthError(
  error: unknown,
  includeHeaders = false,
): unknown {
  if (!isRecord(error)) throw error;
  const statusCode =
    typeof error.statusCode === "number"
      ? error.statusCode
      : error.status === "FOUND"
        ? 302
        : undefined;
  if (statusCode === undefined) throw error;
  if (statusCode >= 300 && statusCode < 400) {
    const location = referenceErrorLocation(error);
    if (location !== undefined) {
      if (includeHeaders) {
        return {
          ok: true,
          redirect: true,
          location,
          headers: referenceHeaderPairs(error.headers),
        };
      }
      return { ok: true, redirect: true, location };
    }
  }
  const body = isRecord(error.body) ? error.body : {};
  const code = typeof body.code === "string" ? body.code : "";
  const message =
    typeof body.message === "string"
      ? body.message
      : typeof error.message === "string"
        ? error.message
        : "";
  return { ok: false, status: statusCode, code, message };
}

async function runReferenceOAuthDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
  getState: () => unknown,
): Promise<unknown> {
  if (operation === "oauth.direct.state") {
    return getState() ?? null;
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const includeHeaders = input.returnHeaders === true;
  if (operation === "oauth.direct.begin") {
    const body = isRecord(input.body) ? input.body : {};
    const method = authApi.signInSocial;
    if (typeof method !== "function") {
      throw new Error("Reference signInSocial API is unavailable");
    }
    const args: Record<string, unknown> = { body, headers };
    if (includeHeaders) args.returnHeaders = true;
    try {
      const raw = await (
        method as (input: Record<string, unknown>) => Promise<unknown>
      ).call(authApi, args);
      return referenceOAuthEnvelope(raw, includeHeaders);
    } catch (error) {
      const mapped = referenceOAuthError(error, includeHeaders);
      return mapped;
    }
  }
  if (operation === "oauth.direct.linkBegin") {
    const method = authApi.linkSocialAccount;
    if (typeof method !== "function") {
      throw new Error("Reference linkSocialAccount API is unavailable");
    }
    const body = {
      provider: "github",
      callbackURL:
        typeof input.callbackURL === "string" ? input.callbackURL : "/done",
    };
    try {
      const raw = await (
        method as (input: Record<string, unknown>) => Promise<unknown>
      ).call(authApi, { body, headers, returnHeaders: true });
      return referenceOAuthEnvelope(raw, true);
    } catch (error) {
      return referenceOAuthError(error, includeHeaders);
    }
  }
  if (operation === "oauth.direct.callback") {
    const method = authApi.callbackOAuth;
    if (typeof method !== "function") {
      throw new Error("Reference callbackOAuth API is unavailable");
    }
    const id = typeof input.id === "string" ? input.id : "github";
    const requestedMethod =
      typeof input.method === "string" ? input.method.toUpperCase() : "GET";
    const args: Record<string, unknown> = {
      params: { id },
      headers,
    };
    const query: Record<string, unknown> = isRecord(input.query)
      ? { ...input.query }
      : {};
    if (isRecord(input.query) === false && requestedMethod === "GET") {
      for (const [key, value] of Object.entries(input)) {
        if (
          key === "id" ||
          key === "method" ||
          key === "returnHeaders" ||
          key === "cookie" ||
          key === "body" ||
          key === "query"
        ) {
          continue;
        }
        query[key] = value;
      }
    }
    if (Object.keys(query).length > 0) args.query = query;
    if (isRecord(input.body)) args.body = input.body;
    if (requestedMethod === "POST") args.method = "POST";
    if (includeHeaders) args.returnHeaders = true;
    try {
      const raw = await (
        method as (input: Record<string, unknown>) => Promise<unknown>
      ).call(authApi, args);
      return referenceOAuthEnvelope(raw, includeHeaders);
    } catch (error) {
      return referenceOAuthError(error, includeHeaders);
    }
  }
  if (
    operation === "oauth.facade.callback" ||
    operation === "oauth.facade.callbackPost" ||
    operation === "oauth.facade.finish"
  ) {
    const method = authApi.callbackOAuth;
    if (typeof method !== "function") {
      throw new Error("Reference callbackOAuth API is unavailable");
    }
    const id = typeof input.id === "string" ? input.id : "github";
    const fields: Record<string, unknown> = {};
    for (const key of [
      "code",
      "error",
      "device_id",
      "error_description",
      "state",
      "user",
      "iss",
    ]) {
      if (typeof input[key] === "string") fields[key] = input[key];
    }
    const args: Record<string, unknown> = {
      params: { id },
      headers,
    };
    if (operation === "oauth.facade.callbackPost") {
      args.method = "POST";
      if (Object.keys(fields).length > 0) args.body = fields;
    } else if (Object.keys(fields).length > 0) {
      args.query = fields;
    }
    if (includeHeaders) args.returnHeaders = true;
    try {
      const raw = await (
        method as (input: Record<string, unknown>) => Promise<unknown>
      ).call(authApi, args);
      return referenceOAuthEnvelope(raw, includeHeaders);
    } catch (error) {
      return referenceOAuthError(error, includeHeaders);
    }
  }
  if (operation === "oauth.facade.begin") {
    const body = isRecord(input.body) ? input.body : {};
    const method = authApi.signInSocial;
    if (typeof method !== "function") {
      throw new Error("Reference signInSocial API is unavailable");
    }
    try {
      const raw = await (
        method as (input: Record<string, unknown>) => Promise<unknown>
      ).call(authApi, { body, headers });
      return { ok: true, value: raw === undefined ? null : raw };
    } catch (error) {
      return referenceOAuthError(error, includeHeaders);
    }
  }
  throw new Error(`Unknown OAuth direct operation: ${operation}`);
}


function fixtureEmailValidator(): Record<string, unknown> {
  return {
    "~standard": {
      version: 1,
      vendor: "bloody-fixture",
      validate(value: unknown): unknown {
        if (
          typeof value !== "string" ||
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
        ) {
          return { issues: [{ message: "Invalid email address" }] };
        }
        return { value };
      },
    },
  };
}

function translateAdditionalFieldFixtures(
  raw: unknown,
): unknown {
  if (!isRecord(raw)) return raw;
  const out: Record<string, unknown> = { ...raw };
  for (const [name, value] of Object.entries(raw)) {
    if (!isRecord(value)) continue;
    const next: Record<string, unknown> = { ...value };
    if (isRecord(value.validator)) {
      if (value.validator.kind !== "email") {
        throw new Error(`Unsupported validator fixture for ${name}`);
      }
      next.validator = { input: fixtureEmailValidator() };
    }
    if (isRecord(value.transform)) {
      const kind = value.transform.kind;
      if (kind === "lowercase") {
        next.transform = { input: (v: unknown) => String(v).toLowerCase() };
      } else if (kind === "uppercase") {
        next.transform = { input: (v: unknown) => String(v).toUpperCase() };
      } else if (kind === "trim") {
        next.transform = { input: (v: unknown) => String(v).trim() };
      } else if (kind === "prefix") {
        const prefix =
          typeof value.transform.prefix === "string"
            ? value.transform.prefix
            : "";
        if (prefix.length === 0) {
          throw new Error(`Missing prefix for ${name} transform fixture`);
        }
        next.transform = { input: (v: unknown) => `${prefix}${String(v)}` };
      } else {
        throw new Error(`Unsupported transform fixture for ${name}`);
      }
    }
    out[name] = next;
  }
  return out;
}

function applyReferenceOptionFixtures(
  options: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...options };
  if (isRecord(options.user)) {
    const user: Record<string, unknown> = { ...options.user };
    if (isRecord(user.validateUserInfo)) {
      const fixture = user.validateUserInfo;
      const action =
        typeof fixture.action === "string" ? fixture.action : "";
      const method =
        typeof fixture.method === "string" ? fixture.method : "";
      const providerId =
        typeof fixture.providerId === "string" ? fixture.providerId : "";
      const errorCode =
        typeof fixture.errorCode === "string" ? fixture.errorCode : "";
      const errorDescription =
        typeof fixture.errorDescription === "string"
          ? fixture.errorDescription
          : "";
      const throwMessage =
        typeof fixture.throwMessage === "string" ? fixture.throwMessage : "";
      user.validateUserInfo = async (data: unknown): Promise<unknown> => {
        const source = isRecord(data) && isRecord(data.source)
          ? data.source
          : {};
        const sourceAction =
          typeof source.action === "string" ? source.action : "";
        const sourceMethod =
          typeof source.method === "string" ? source.method : "";
        const oauth = isRecord(source.oauth) ? source.oauth : {};
        const sourceProvider =
          typeof oauth.providerId === "string" ? oauth.providerId : "";
        if (action.length > 0 && sourceAction !== action) return undefined;
        if (method.length > 0 && sourceMethod !== method) return undefined;
        if (providerId.length > 0 && sourceProvider !== providerId) {
          return undefined;
        }
        if (throwMessage.length > 0) {
          throw new Error(throwMessage);
        }
        if (errorCode.length > 0) {
          return {
            error: errorCode,
            errorDescription:
              errorDescription.length > 0 ? errorDescription : undefined,
          };
        }
        return undefined;
      };
    }
    if (user.additionalFields !== undefined) {
      user.additionalFields = translateAdditionalFieldFixtures(
        user.additionalFields,
      );
    }
    out.user = user;
  }
  if (isRecord(options.session)) {
    const session: Record<string, unknown> = { ...options.session };
    if (session.additionalFields !== undefined) {
      session.additionalFields = translateAdditionalFieldFixtures(
        session.additionalFields,
      );
    }
    out.session = session;
  }
  if (isRecord(options.account)) {
    const account: Record<string, unknown> = { ...options.account };
    if (account.additionalFields !== undefined) {
      account.additionalFields = translateAdditionalFieldFixtures(
        account.additionalFields,
      );
    }
    out.account = account;
  }
  return out;
}


type ReferenceFixtureConfig = {
  id: string;
  supportsIdToken: boolean;
  requiresIdTokenNonce: boolean;
  supportsRefresh: boolean;
  supportsUserInfo: boolean;
  verifyMode: string;
  validTokens: string[];
  expectedNonce: string;
  profile: {
    name: string;
    email: string;
    image: string;
    emailVerified: boolean;
    subject: string;
    data: Record<string, unknown>;
  };
  userFields: Record<string, unknown>;
  accountFields: Record<string, unknown> | undefined;
  accountFieldsError: string;
  userInfoNull: boolean;
  refreshMode: string;
  refreshAccessToken: string;
  refreshRefreshToken: string;
  refreshIdToken: string;
  refreshExpiresIn: number;
  exchangeAccessToken: string;
  exchangeRefreshToken: string;
  exchangeIdToken: string;
  exchangeExpiresIn: number;
  lastTokens?: unknown;
  lastProfile?: unknown;
};

function parseReferenceFixtureConfig(input: Record<string, unknown>): ReferenceFixtureConfig {
  const profileRaw = isRecord(input.profile) ? input.profile : {};
  const subject =
    typeof profileRaw.subject === "string" ? profileRaw.subject : "fixture-subject";
  const data = isRecord(profileRaw.data)
    ? { ...profileRaw.data, sub: subject }
    : { sub: subject };
  const str = (key: string, fallback: string): string =>
    typeof input[key] === "string" ? (input[key] as string) : fallback;
  const bool = (key: string, fallback: boolean): boolean =>
    typeof input[key] === "boolean" ? (input[key] as boolean) : fallback;
  const num = (key: string, fallback: number): number =>
    typeof input[key] === "number" ? (input[key] as number) : fallback;
  let accountFields: Record<string, unknown> | undefined;
  if (isRecord(input.accountFields)) {
    accountFields = { ...input.accountFields };
  } else if (typeof input.accountFieldsJson === "string") {
    try {
      const parsed = JSON.parse(input.accountFieldsJson);
      if (isRecord(parsed)) accountFields = parsed;
    } catch {
      accountFields = undefined;
    }
  }
  const userFields = isRecord(input.userFields) ? { ...input.userFields } : {};
  return {
    id: str("id", "fixture"),
    supportsIdToken: bool("supportsIdToken", true),
    requiresIdTokenNonce: bool("requiresIdTokenNonce", false),
    supportsRefresh: bool("supportsRefresh", true),
    supportsUserInfo: bool("supportsUserInfo", true),
    verifyMode: str("verifyMode", "accept"),
    validTokens: Array.isArray(input.validTokens)
      ? input.validTokens.filter((v): v is string => typeof v === "string")
      : [],
    expectedNonce: str("expectedNonce", ""),
    profile: {
      name: typeof profileRaw.name === "string" ? profileRaw.name : "Fixture User",
      email: typeof profileRaw.email === "string" ? profileRaw.email : "",
      image: typeof profileRaw.image === "string" ? profileRaw.image : "",
      emailVerified:
        typeof profileRaw.emailVerified === "boolean"
          ? profileRaw.emailVerified
          : true,
      subject,
      data,
    },
    userFields,
    accountFields,
    accountFieldsError: str("accountFieldsError", ""),
    userInfoNull: bool("userInfoNull", false),
    refreshMode: str("refreshMode", "rotate"),
    refreshAccessToken: str("refreshAccessToken", "fixture-refreshed-access-token"),
    refreshRefreshToken: str("refreshRefreshToken", "fixture-refreshed-refresh-token"),
    refreshIdToken: str("refreshIdToken", "fixture-refreshed-id-token"),
    refreshExpiresIn: num("refreshExpiresIn", 3600),
    exchangeAccessToken: str("exchangeAccessToken", "fixture-access-token"),
    exchangeRefreshToken: str("exchangeRefreshToken", "fixture-refresh-token"),
    exchangeIdToken: str("exchangeIdToken", "fixture-id-token"),
    exchangeExpiresIn: num("exchangeExpiresIn", 3600),
  };
}

function referenceFixtureTokens(
  config: ReferenceFixtureConfig,
  mode: "exchange" | "refresh",
): Record<string, unknown> {
  const expiresIn =
    mode === "exchange" ? config.exchangeExpiresIn : config.refreshExpiresIn;
  const accessToken =
    mode === "exchange"
      ? config.exchangeAccessToken
      : config.refreshAccessToken;
  const refreshRaw =
    mode === "exchange"
      ? config.exchangeRefreshToken
      : config.refreshMode === "no_rotate"
        ? ""
        : config.refreshRefreshToken;
  const idTokenRaw =
    mode === "exchange"
      ? config.supportsIdToken
        ? config.exchangeIdToken
        : ""
      : config.refreshIdToken;
  return {
    tokenType: "bearer",
    accessToken,
    refreshToken: refreshRaw.length > 0 ? refreshRaw : undefined,
    accessTokenExpiresAt:
      expiresIn > 0 ? new Date(Date.now() + expiresIn * 1000) : undefined,
    refreshTokenExpiresAt: undefined,
    scopes: [],
    idToken: idTokenRaw.length > 0 ? idTokenRaw : undefined,
  };
}

function referenceFixtureUserInfo(config: ReferenceFixtureConfig): Record<string, unknown> {
  return {
    user: {
      name: config.profile.name,
      email: config.profile.email.length > 0 ? config.profile.email : undefined,
      image: config.profile.image.length > 0 ? config.profile.image : undefined,
      emailVerified: config.profile.emailVerified,
      ...config.userFields,
    },
    data: config.profile.data,
  };
}

function buildReferenceFixtureProvider(config: ReferenceFixtureConfig): Record<string, unknown> {
  const provider: Record<string, unknown> = {
    id: config.id,
    name: "Fixture",
    accountSubject: ({ profile }: { profile?: Record<string, unknown> }) =>
      profile && typeof profile.sub === "string"
        ? profile.sub
        : config.profile.subject,
    requiresIdTokenNonce: config.requiresIdTokenNonce,
    createAuthorizationURL(data: {
      state: string;
      codeVerifier?: string;
      redirectURI: string;
      scopes?: string[];
      loginHint?: string;
      idTokenNonce?: string;
      additionalParams?: Record<string, string>;
    }): URL {
      const url = new URL("https://fixture.example.test/authorize");
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", `${config.id}-client`);
      url.searchParams.set("redirect_uri", data.redirectURI);
      url.searchParams.set("state", data.state);
      url.searchParams.set(
        "code_challenge",
        createHash("sha256").update(data.codeVerifier ?? "").digest("base64url"),
      );
      url.searchParams.set("code_challenge_method", "S256");
      if (data.scopes && data.scopes.length > 0) {
        url.searchParams.set("scope", data.scopes.join(" "));
      }
      if (data.loginHint) url.searchParams.set("login_hint", data.loginHint);
      if (data.idTokenNonce) url.searchParams.set("nonce", data.idTokenNonce);
      for (const [key, value] of Object.entries(data.additionalParams ?? {})) {
        url.searchParams.set(key, value);
      }
      return url;
    },
    async validateAuthorizationCode() {
      return referenceFixtureTokens(config, "exchange");
    },
    ...(config.supportsRefresh
      ? {
          async refreshAccessToken() {
            if (config.refreshMode === "fail" || config.refreshMode === "error_200") {
              throw new Error("provider refresh failed");
            }
            return referenceFixtureTokens(config, "refresh");
          },
        }
      : {}),
    async getUserInfo(tokens: unknown) {
      config.lastTokens = tokens ?? null;
      if (config.userInfoNull) return null;
      const info = referenceFixtureUserInfo(config);
      config.lastProfile = isRecord(info) ? info.user ?? null : null;
      return info;
    },
    async getUserInfoFromIdToken(idToken: string) {
      config.lastTokens = { idToken };
      if (config.userInfoNull) return null;
      const info = referenceFixtureUserInfo(config);
      config.lastProfile = isRecord(info) ? info.user ?? null : null;
      return info;
    },
    disableImplicitSignUp: false,
    disableSignUp: false,
    options: {
      clientId: `${config.id}-client`,
      clientSecret: "fixture-secret",
      verifyIdToken: async (token: string, nonce?: string) => {
        if (config.verifyMode === "reject") return false;
        if (config.validTokens.length > 0 && !config.validTokens.includes(token)) {
          return false;
        }
        if (config.expectedNonce.length > 0 && nonce !== config.expectedNonce) {
          return false;
        }
        return true;
      },
      getAccountFields: async (tokens: unknown, userInfo: unknown) => {
        config.lastTokens = tokens ?? null;
        config.lastProfile = userInfo ?? null;
        if (config.accountFieldsError.length > 0) {
          throw new Error(config.accountFieldsError);
        }
        return config.accountFields;
      },
    },
  };
  return provider;
}

async function installReferenceFixtureProvider(
  authContext: Record<string, unknown>,
  config: ReferenceFixtureConfig,
): Promise<void> {
  const list = authContext.socialProviders;
  if (!Array.isArray(list)) {
    throw new Error("Reference socialProviders is unavailable");
  }
  for (let i = list.length - 1; i >= 0; i -= 1) {
    const entry = list[i];
    if (isRecord(entry) && entry.id === config.id) list.splice(i, 1);
  }
  list.push(buildReferenceFixtureProvider(config));
}


async function runReferenceOrganizationDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("organization.facade.");
  const suffix = isFacade
    ? operation.slice("organization.facade.".length)
    : operation.startsWith("organization.direct.")
      ? operation.slice("organization.direct.".length)
      : "";
  const methodBySuffix: Record<string, string> = {
    create: "createOrganization",
    update: "updateOrganization",
    delete: "deleteOrganization",
    setActive: "setActiveOrganization",
    getOrganization: "getOrganization",
    getFullOrganization: "getFullOrganization",
    list: "listOrganizations",
    invite: "createInvitation",
    cancelInvitation: "cancelInvitation",
    acceptInvitation: "acceptInvitation",
    getInvitation: "getInvitation",
    rejectInvitation: "rejectInvitation",
    listInvitations: "listInvitations",
    getActiveMember: "getActiveMember",
    checkSlug: "checkOrganizationSlug",
    addMember: "addMember",
    removeMember: "removeMember",
    updateMemberRole: "updateMemberRole",
    leave: "leaveOrganization",
    listUserInvitations: "listUserInvitations",
    listMembers: "listMembers",
    getActiveMemberRole: "getActiveMemberRole",
    hasPermission: "hasPermission",
    createTeam: "createTeam",
    removeTeam: "removeTeam",
    updateTeam: "updateTeam",
    listOrganizationTeams: "listOrganizationTeams",
    listTeams: "listOrganizationTeams",
    setActiveTeam: "setActiveTeam",
    listUserTeams: "listUserTeams",
    listTeamMembers: "listTeamMembers",
    addTeamMember: "addTeamMember",
    removeTeamMember: "removeTeamMember",
    createOrgRole: "createOrgRole",
    createRole: "createOrgRole",
    deleteOrgRole: "deleteOrgRole",
    deleteRole: "deleteOrgRole",
    listOrgRoles: "listOrgRoles",
    listRoles: "listOrgRoles",
    getOrgRole: "getOrgRole",
    getRole: "getOrgRole",
    updateOrgRole: "updateOrgRole",
    updateRole: "updateOrgRole",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown organization direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const hasHeaders = headers.has("cookie");
  const getMethods = new Set([
    "getOrganization",
    "getFullOrganization",
    "listOrganizations",
    "getInvitation",
    "listInvitations",
    "listUserInvitations",
    "getActiveMember",
    "listMembers",
    "getActiveMemberRole",
    "listOrganizationTeams",
    "listUserTeams",
    "listTeamMembers",
    "listOrgRoles",
    "getOrgRole",
  ]);
  const body = isRecord(input.body) ? input.body : {};
  const query = isRecord(input.query) ? input.query : {};
  const args: Record<string, unknown> = getMethods.has(methodName)
    ? { query }
    : { body };
  if (hasHeaders) args.headers = headers;
  try {
    const raw = await (
      method as (args: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    const rendered = raw === undefined ? null : raw;
    return isFacade
      ? { ok: true, status: 200, value: rendered }
      : { ok: true, status: 200, value: rendered, headers: [] };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: [],
    };
  }
}

async function runReferenceAccessDirect(
  cloneRequire: ReturnType<typeof createRequire>,
  input: Record<string, unknown>,
): Promise<unknown> {
  const access = await loadReferenceAccessModule(cloneRequire);
  const toStatementMap = (value: unknown): Record<string, string[]> => {
    if (isRecord(value)) {
      const out: Record<string, string[]> = {};
      for (const [resource, actions] of Object.entries(value)) {
        if (Array.isArray(actions)) {
          out[resource] = actions.map((action) => String(action));
        }
      }
      return out;
    }
    if (Array.isArray(value)) {
      const out: Record<string, string[]> = {};
      for (const entry of value) {
        if (!isRecord(entry) || typeof entry.resource !== "string") continue;
        const actions = Array.isArray(entry.actions)
          ? entry.actions.map((action) => String(action))
          : [];
        out[entry.resource] = actions;
      }
      return out;
    }
    return {};
  };
  const statements = toStatementMap(input.statements);
  const roleInput = isRecord(input.role) && Array.isArray(input.role.statements)
    ? input.role.statements
    : input.role ?? input.statements;
  const roleStatements = toStatementMap(roleInput);
  const ac = access.createAccessControl(
    Object.keys(statements).length > 0 ? statements : ORGANIZATION_DEFAULT_STATEMENTS,
  );
  const role = ac.newRole(roleStatements) as {
    authorize: (request: unknown, connector?: string) => unknown;
  };
  const request = isRecord(input.request)
    ? input.request
    : isRecord(input.permissions)
      ? input.permissions
      : {};
  const connector = typeof input.connector === "string" ? input.connector : undefined;
  return role.authorize(request, connector);
}

function referenceRegistryInventory(
  authApi: Record<string, unknown>,
): Record<string, unknown> {
  const operations: Array<Record<string, unknown>> = [];
  const seen = new Set<string>();
  for (const [key, value] of Object.entries(authApi)) {
    if (typeof value !== "function") continue;
    const fn = value as unknown as {
      path?: unknown;
      options?: { method?: unknown };
    };
    if (typeof fn.path !== "string" || fn.path.length === 0) continue;
    const method =
      typeof fn.options?.method === "string"
        ? fn.options.method.toUpperCase()
        : "POST";
    const pair = `${method} ${fn.path}`;
    if (seen.has(pair)) continue;
    seen.add(pair);
    const visibility = key === "setPassword" ? "private" : "public";
    operations.push({
      id: key,
      method,
      path: fn.path,
      visibility,
      policy: "public",
      errors: [],
      input_type: "",
      output_type: "",
    });
  }
  return {
    operations,
    public_types: [],
    features: [],
  };
}

async function runReferenceLinkedDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  if (operation.startsWith("linked.facade.")) {
    operation = operation.replace("linked.facade.", "linked.direct.");
  }
  const headers = new Headers();
  const hasCookie =
    typeof input.cookie === "string" && input.cookie.length > 0;
  if (hasCookie) {
    headers.set("cookie", input.cookie as string);
  }
  const body = isRecord(input.body) ? input.body : {};
  let query: Record<string, unknown> = isRecord(input.query) ? { ...input.query } : {};
  if (operation === "linked.direct.callback" && !isRecord(input.query)) {
    for (const key of ["code", "error", "error_description", "state", "user", "iss", "device_id"]) {
      if (typeof input[key] === "string") query[key] = input[key];
    }
  }
  const withHeaders = (args: Record<string, unknown>): Record<string, unknown> =>
    hasCookie ? { ...args, headers } : args;
  let methodName: string;
  let args: Record<string, unknown>;
  if (operation === "linked.direct.linkSocial") {
    methodName = "linkSocialAccount";
    args = withHeaders({ body });
  } else if (operation === "linked.direct.signInSocial") {
    methodName = "signInSocial";
    args = withHeaders({ body });
  } else if (operation === "linked.direct.getAccessToken") {
    methodName = "getAccessToken";
    args = withHeaders({ body });
  } else if (operation === "linked.direct.refreshToken") {
    methodName = "refreshToken";
    args = withHeaders({ body });
  } else if (operation === "linked.direct.unlinkAccount") {
    methodName = "unlinkAccount";
    args = withHeaders({ body });
  } else if (operation === "linked.direct.listAccounts") {
    methodName = "listUserAccounts";
    args = withHeaders({});
  } else if (operation === "linked.direct.accountInfo") {
    methodName = "accountInfo";
    args = withHeaders({ query });
  } else if (operation === "linked.direct.callback") {
    methodName = "callbackOAuth";
    const id = typeof input.id === "string" ? input.id : "fixture";
    args = withHeaders({ params: { id }, query });
  } else if (operation === "oneTap.facade.callback") {
    methodName = "oneTapCallback";
    args = withHeaders({ body });
  } else {
    throw new Error(`Unknown linked direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  args.returnHeaders = true;
  try {
    const raw = await (
      method as (input: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    if (isRecord(raw) && "response" in raw) {
      const value = raw.response === undefined ? null : raw.response;
      return {
        ok: true,
        status: 200,
        value,
        headers: referenceHeaderPairs(raw.headers),
      };
    }
    return {
      ok: true,
      status: 200,
      value: raw === undefined ? null : raw,
      headers: [],
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number"
        ? error.statusCode
        : error.status === "FOUND"
          ? 302
          : 500;
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (statusCode >= 300 && statusCode < 400) {
      const location = referenceErrorLocation(error) ?? "";
      return {
        ok: true,
        redirect: true,
        status: statusCode,
        location,
        headers: errorHeaders,
      };
    }
    const errorBody = isRecord(error.body) ? error.body : {};
    return {
      ok: false,
      status: statusCode,
      code: typeof errorBody.code === "string" ? errorBody.code : "",
      message:
        typeof errorBody.message === "string"
          ? errorBody.message
          : typeof error.message === "string"
            ? error.message
            : "",
      headers: errorHeaders,
    };
  }
}

async function runReferenceAdminDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("admin.facade.");
  const suffix = isFacade
    ? operation.slice("admin.facade.".length)
    : operation.startsWith("admin.direct.")
      ? operation.slice("admin.direct.".length)
      : "";
  const methodBySuffix: Record<string, string> = {
    setRole: "setRole",
    setUserRole: "setRole",
    getUser: "getUser",
    createUser: "createUser",
    adminUpdateUser: "adminUpdateUser",
    updateUser: "adminUpdateUser",
    listUsers: "listUsers",
    listUserSessions: "listUserSessions",
    adminListUserSessions: "listUserSessions",
    unbanUser: "unbanUser",
    banUser: "banUser",
    impersonateUser: "impersonateUser",
    stopImpersonating: "stopImpersonating",
    revokeUserSession: "revokeUserSession",
    revokeUserSessions: "revokeUserSessions",
    removeUser: "removeUser",
    setUserPassword: "setUserPassword",
    userHasPermission: "userHasPermission",
    hasPermission: "userHasPermission",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown admin direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const hasHeaders = headers.has("cookie");
  const body = isRecord(input.body) ? input.body : {};
  const query = isRecord(input.query) ? input.query : {};
  const getMethods = new Set(["getUser", "listUsers"]);
  let args: Record<string, unknown>;
  if (getMethods.has(methodName)) {
    args = { query };
  } else if (methodName === "stopImpersonating") {
    args = {};
  } else {
    args = { body };
  }
  if (hasHeaders) args.headers = headers;
  try {
    const raw = await (
      method as (args: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    const rendered = raw === undefined ? null : raw;
    return isFacade
      ? { ok: true, status: 200, value: rendered }
      : { ok: true, status: 200, value: rendered, headers: [] };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: [],
    };
  }
}

async function runReferenceAccountDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const isFacade = operation.includes(".facade.");
  const isAnonymous = operation.startsWith("anonymous.");
  const suffix = operation.slice(
    operation.indexOf(isFacade ? ".facade." : ".direct.") +
      (isFacade ? ".facade.".length : ".direct.".length),
  );
  let methodName = "";
  const args: Record<string, unknown> = {};
  if (isAnonymous) {
    if (suffix === "signIn" || suffix === "signInAnonymous") {
      methodName = "signInAnonymous";
    } else if (suffix === "delete" || suffix === "deleteAnonymousUser") {
      methodName = "deleteAnonymousUser";
    } else {
      throw new Error(`Unknown anonymous direct operation: ${operation}`);
    }
  } else if (suffix === "signIn" || suffix === "signInUsername") {
    methodName = "signInUsername";
    const body = isRecord(input.body) ? { ...input.body } : {};
    if (!isRecord(input.body)) {
      for (const key of [
        "username",
        "password",
        "rememberMe",
        "callbackURL",
      ]) {
        if (input[key] !== undefined) body[key] = input[key];
      }
    }
    args.body = body;
  } else if (
    suffix === "isAvailable" ||
    suffix === "isUsernameAvailable"
  ) {
    methodName = "isUsernameAvailable";
    const body = isRecord(input.body)
      ? { ...input.body }
      : { username: typeof input.username === "string" ? input.username : "" };
    args.body = body;
  } else {
    throw new Error(`Unknown username direct operation: ${operation}`);
  }
  args.headers = headers;
  if (!isFacade) args.returnHeaders = true;
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headerPairs = (value: unknown): Array<[string, string]> => {
    if (!(value instanceof Headers)) return [];
    const pairs: Array<[string, string]> = [];
    const getSetCookie = (value as Headers & { getSetCookie?: () => string[] })
      .getSetCookie;
    if (typeof getSetCookie === "function") {
      for (const cookie of getSetCookie.call(value)) {
        pairs.push(["set-cookie", cookie]);
      }
    }
    return pairs;
  };
  try {
    const raw = await (
      method as (args: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    if (!isFacade && isRecord(raw) && "response" in raw) {
      return {
        ok: true,
        status: 200,
        value: raw.response === undefined ? null : raw.response,
        headers: headerPairs(raw.headers),
      };
    }
    const value = raw === undefined ? null : raw;
    return isFacade
      ? { ok: true, status: 200, value }
      : { ok: true, status: 200, value, headers: [] };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: [],
    };
  }
}

async function runReferenceMagicLinkDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("magicLink.facade.");
  const suffix = operation.startsWith("magicLink.facade.")
    ? operation.slice("magicLink.facade.".length)
    : operation.startsWith("magicLink.direct.")
      ? operation.slice("magicLink.direct.".length)
      : "";
  const methodBySuffix: Record<string, string> = {
    signInMagicLink: "signInMagicLink",
    send: "signInMagicLink",
    signIn: "signInMagicLink",
    magicLinkVerify: "magicLinkVerify",
    verify: "magicLinkVerify",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown magic-link direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const body = isRecord(input.body) ? input.body : {};
  const args: Record<string, unknown> =
    methodName === "magicLinkVerify"
      ? { query: body, headers, asResponse: true }
      : { body, headers, asResponse: true };
  const headerPairs = (response: Response): Array<[string, string]> => {
    const pairs: Array<[string, string]> = [];
    response.headers.forEach((value, key) => {
      if (key.toLowerCase() !== "set-cookie") {
        pairs.push([key.toLowerCase(), value]);
      }
    });
    const cookies =
      typeof response.headers.getSetCookie === "function"
        ? response.headers.getSetCookie()
        : [];
    for (const cookie of cookies) pairs.push(["set-cookie", cookie]);
    return pairs;
  };
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const location = response.headers.get("location") ?? "";
    if (status >= 300 && status < 400) {
      if (isFacade) {
        return { ok: true, status: 200, value: { redirect: true, url: location } };
      }
      return {
        ok: true,
        redirect: true,
        status,
        location,
        headers: headerPairs(response),
      };
    }
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) {
        return { ok: false, status, code, message };
      }
      return {
        ok: false,
        status,
        code,
        message,
        headers: headerPairs(response),
      };
    }
    if (isFacade) {
      if (methodName === "magicLinkVerify") {
        const value = isRecord(parsed) ? parsed : {};
        return {
          ok: true,
          status: 200,
          value: {
            redirect: false,
            ...(typeof value.token === "string" ? { token: value.token } : {}),
            ...(value.user !== undefined ? { user: value.user } : {}),
            ...(value.session !== undefined ? { session: value.session } : {}),
          },
        };
      }
      return { ok: true, status: 200, value: parsed };
    }
    return {
      ok: true,
      status,
      value: parsed,
      headers: headerPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number"
        ? error.statusCode
        : error.status === "FOUND"
          ? 302
          : 500;
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (statusCode >= 300 && statusCode < 400) {
      const location = referenceErrorLocation(error) ?? "";
      if (isFacade) {
        return { ok: true, status: 200, value: { redirect: true, url: location } };
      }
      return {
        ok: true,
        redirect: true,
        status: statusCode,
        location,
        headers: errorHeaders,
      };
    }
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    if (isFacade) {
      return { ok: false, status: statusCode, code, message };
    }
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

function referenceSessionHeaderPairs(response: Response): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() !== "set-cookie") {
      pairs.push([key.toLowerCase(), value]);
    }
  });
  const cookies =
    typeof response.headers.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : [];
  for (const cookie of cookies) pairs.push(["set-cookie", cookie]);
  return pairs;
}

function referenceSessionHeaders(input: Record<string, unknown>): Headers {
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  if (isRecord(input.headers)) {
    for (const [key, value] of Object.entries(input.headers)) {
      if (typeof value === "string") headers.set(key, value);
    }
  }
  return headers;
}

async function runReferenceMultiSessionDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("multiSession.facade.");
  const prefix = isFacade ? "multiSession.facade." : "multiSession.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    listDeviceSessions: "listDeviceSessions",
    listDevice: "listDeviceSessions",
    list: "listDeviceSessions",
    setActiveSession: "setActiveSession",
    setActive: "setActiveSession",
    revokeDeviceSession: "revokeDeviceSession",
    revoke: "revokeDeviceSession",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown multi-session direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const body = isRecord(input.body) ? input.body : {};
  const args: Record<string, unknown> =
    methodName === "listDeviceSessions"
      ? { headers, asResponse: true }
      : { body, headers, asResponse: true };
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceCustomSessionDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("customSession.facade.");
  const prefix = isFacade ? "customSession.facade." : "customSession.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  if (suffix !== "getSession" && suffix !== "get") {
    throw new Error(`Unknown custom-session direct operation: ${operation}`);
  }
  const method = authApi.getSession;
  if (typeof method !== "function") {
    throw new Error("Reference getSession API is unavailable");
  }
  const headers = referenceSessionHeaders(input);
  const query = isRecord(input.query)
    ? input.query
    : isRecord(input.body)
      ? input.body
      : {};
  const args: Record<string, unknown> = { headers, asResponse: true };
  if (Object.keys(query).length > 0) args.query = query;
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

function referenceAdditionalFieldsDeclarations(
  profile: ReferenceProfile,
): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  for (const model of ["user", "session", "account", "verification"] as const) {
    const specs = referenceAdditionalFieldSpecs(profile, model as "user" | "session");
    if (model === "account" || model === "verification") {
      const options = profile.options as Record<string, unknown>;
      const modelOptions = isRecord(options[model]) ? options[model] : {};
      const raw = modelOptions.additionalFields;
      if (!isRecord(raw)) continue;
      for (const [name, value] of Object.entries(raw)) {
        if (!isRecord(value)) continue;
        specs[name] = value;
      }
    }
    for (const [name, spec] of Object.entries(specs)) {
      const type = typeof spec.type === "string" ? spec.type : "";
      if (type.length === 0) continue;
      const hasDefault = Object.prototype.hasOwnProperty.call(spec, "defaultValue");
      const entry: Record<string, unknown> = {
        model,
        name,
        column: typeof spec.fieldName === "string" && spec.fieldName.length > 0 ? spec.fieldName : name,
        type,
        required: spec.required !== false,
        input: spec.input !== false,
        returned: spec.returned !== false,
        hasDefault,
        unique: spec.unique === true,
        index: spec.index === true,
        bigint: spec.bigint === true,
      };
      if (hasDefault) {
        entry.defaultJson = JSON.stringify(spec.defaultValue);
      }
      if (isRecord(spec.validator) && typeof spec.validator.kind === "string") {
        entry.validator = spec.validator.kind;
      }
      if (isRecord(spec.transform) && typeof spec.transform.kind === "string") {
        entry.transform = spec.transform.kind;
      }
      out.push(entry);
    }
  }
  return out;
}

function referenceLastLoginMethodDescription(
  profile: ReferenceProfile,
): Record<string, unknown> {
  const config = profile.lastLoginMethod;
  if (!config) return {};
  const policy = config.beforeStoreCookie;
  return {
    cookieName: config.cookieName,
    maxAge: config.maxAge,
    storeInDatabase: config.storeInDatabase,
    fieldColumn: config.schema?.user?.lastLoginMethod ?? "lastLoginMethod",
    resolverRules: config.customResolveMethod,
    beforeStoreCookie: {
      mode: policy.mode,
      methods:
        policy.mode === "allow_methods" || policy.mode === "deny_methods"
          ? policy.methods
          : [],
    },
  };
}

async function runReferenceBearerDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("bearer.facade.");
  const prefix = isFacade ? "bearer.facade." : "bearer.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    getSession: "getSession",
    get: "getSession",
    listSessions: "listSessions",
    list: "listSessions",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown bearer direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const query = isRecord(input.query)
    ? input.query
    : isRecord(input.body)
      ? input.body
      : {};
  const args: Record<string, unknown> = { headers, asResponse: true };
  if (Object.keys(query).length > 0) args.query = query;
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceExpoDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("expo.facade.");
  const prefix = isFacade ? "expo.facade." : "expo.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  if (suffix !== "expoAuthorizationProxy" && suffix !== "authorizationProxy") {
    throw new Error(`Unknown expo direct operation: ${operation}`);
  }
  const method = authApi.expoAuthorizationProxy;
  if (typeof method !== "function") {
    throw new Error("Reference expoAuthorizationProxy API is unavailable");
  }
  const headers = referenceSessionHeaders(input);
  const query = isRecord(input.query) ? input.query : {};
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, { query, headers, asResponse: true })) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    const location = response.headers.get("location") ?? null;
    const value =
      status >= 300 && status < 400 ? { location } : parsed;
    if (isFacade) {
      return {
        ok: true,
        status,
        value,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    return {
      ok: true,
      status,
      value,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceElectronDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("electron.facade.");
  const prefix = isFacade ? "electron.facade." : "electron.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    electronInitOAuthProxy: "electronInitOAuthProxy",
    initOAuthProxy: "electronInitOAuthProxy",
    electronTransferUser: "electronTransferUser",
    transferUser: "electronTransferUser",
    electronToken: "electronToken",
    token: "electronToken",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown electron direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const query = isRecord(input.query) ? input.query : undefined;
  const body = isRecord(input.body) ? input.body : undefined;
  const args: Record<string, unknown> = { headers, asResponse: true };
  if (methodName === "electronInitOAuthProxy") {
    args.query = query ?? {};
  } else if (methodName === "electronTransferUser") {
    args.query = query ?? {};
    args.body = body ?? {};
  } else {
    args.body = body ?? {};
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    const value =
      status >= 300 && status < 400
        ? { location: response.headers.get("location") ?? null }
        : parsed;
    if (isFacade) {
      return {
        ok: true,
        status,
        value,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    return {
      ok: true,
      status,
      value,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceStripeDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
  origin: string,
  basePath: string,
): Promise<unknown> {
  const isFacade = operation.startsWith("stripe.facade.");
  const prefix = isFacade ? "stripe.facade." : "stripe.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    stripeWebhook: "stripeWebhook",
    webhook: "stripeWebhook",
    upgradeSubscription: "upgradeSubscription",
    upgrade: "upgradeSubscription",
    cancelSubscription: "cancelSubscription",
    cancel: "cancelSubscription",
    restoreSubscription: "restoreSubscription",
    restore: "restoreSubscription",
    listActiveSubscriptions: "listActiveSubscriptions",
    list: "listActiveSubscriptions",
    subscriptionSuccess: "subscriptionSuccess",
    success: "subscriptionSuccess",
    createBillingPortal: "createBillingPortal",
    billingPortal: "createBillingPortal",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown stripe direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const query = isRecord(input.query) ? input.query : undefined;
  const body = isRecord(input.body) ? input.body : undefined;
  const args: Record<string, unknown> = { headers, asResponse: true };
  if (methodName === "stripeWebhook") {
    const rawBody =
      typeof input.rawBody === "string"
        ? input.rawBody
        : typeof input.body === "string"
          ? input.body
          : JSON.stringify(body ?? {});
    if (typeof input.signature === "string") {
      headers.set("stripe-signature", input.signature);
    }
    args.request = new Request(`${origin}${basePath}/stripe/webhook`, {
      method: "POST",
      headers,
      body: rawBody,
    });
  } else if (
    methodName === "listActiveSubscriptions" ||
    methodName === "subscriptionSuccess"
  ) {
    args.query = query ?? {};
  } else {
    args.body = body ?? {};
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    const value =
      status >= 300 && status < 400
        ? { location: response.headers.get("location") ?? null }
        : parsed;
    if (isFacade) {
      return {
        ok: true,
        status,
        value,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    return {
      ok: true,
      status,
      value,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceOneTimeTokenDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("oneTimeToken.facade.");
  const prefix = isFacade
    ? "oneTimeToken.facade."
    : "oneTimeToken.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    generateOneTimeToken: "generateOneTimeToken",
    generate: "generateOneTimeToken",
    verifyOneTimeToken: "verifyOneTimeToken",
    verify: "verifyOneTimeToken",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown one-time-token direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const body = isRecord(input.body) ? input.body : {};
  const args: Record<string, unknown> =
    methodName === "generateOneTimeToken"
      ? { headers, asResponse: true }
      : { body, headers, asResponse: true };
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceApiKeyDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("apiKey.facade.");
  const prefix = isFacade ? "apiKey.facade." : "apiKey.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    createApiKey: "createApiKey",
    create: "createApiKey",
    verifyApiKey: "verifyApiKey",
    verify: "verifyApiKey",
    getApiKey: "getApiKey",
    get: "getApiKey",
    listApiKeys: "listApiKeys",
    list: "listApiKeys",
    updateApiKey: "updateApiKey",
    update: "updateApiKey",
    deleteApiKey: "deleteApiKey",
    delete: "deleteApiKey",
    deleteAllExpiredApiKeys: "deleteAllExpiredApiKeys",
    deleteAllExpired: "deleteAllExpiredApiKeys",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown api-key direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const hasHeaders =
    (typeof input.cookie === "string" && input.cookie.length > 0) ||
    (isRecord(input.headers) && Object.keys(input.headers).length > 0);
  const args: Record<string, unknown> = { asResponse: true };
  if (hasHeaders) args.headers = headers;
  if (methodName === "getApiKey" || methodName === "listApiKeys") {
    const query = isRecord(input.query)
      ? input.query
      : isRecord(input.body)
        ? input.body
        : {};
    args.query = query;
  } else if (methodName !== "deleteAllExpiredApiKeys") {
    args.body = isRecord(input.body) ? input.body : {};
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceJwtDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("jwt.facade.");
  const prefix = isFacade ? "jwt.facade." : "jwt.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    signJWT: "signJWT",
    sign: "signJWT",
    verifyJWT: "verifyJWT",
    verify: "verifyJWT",
    getToken: "getToken",
    token: "getToken",
    getJwtToken: "getToken",
    getJwks: "getJwks",
    jwks: "getJwks",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown jwt direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const hasHeaders =
    (typeof input.cookie === "string" && input.cookie.length > 0) ||
    (isRecord(input.headers) && Object.keys(input.headers).length > 0);
  const args: Record<string, unknown> = { asResponse: true };
  if (hasHeaders) args.headers = headers;
  if (methodName === "signJWT" || methodName === "verifyJWT") {
    args.body = isRecord(input.body) ? input.body : {};
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferencePasskeyDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("passkey.facade.");
  const prefix = isFacade ? "passkey.facade." : "passkey.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    generatePasskeyRegistrationOptions: "generatePasskeyRegistrationOptions",
    generateRegistrationOptions: "generatePasskeyRegistrationOptions",
    generatePasskeyAuthenticationOptions: "generatePasskeyAuthenticationOptions",
    generateAuthenticationOptions: "generatePasskeyAuthenticationOptions",
    verifyPasskeyRegistration: "verifyPasskeyRegistration",
    verifyRegistration: "verifyPasskeyRegistration",
    verifyPasskeyAuthentication: "verifyPasskeyAuthentication",
    verifyAuthentication: "verifyPasskeyAuthentication",
    listPasskeys: "listPasskeys",
    listUserPasskeys: "listPasskeys",
    deletePasskey: "deletePasskey",
    updatePasskey: "updatePasskey",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown passkey direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const hasHeaders =
    (typeof input.cookie === "string" && input.cookie.length > 0) ||
    (isRecord(input.headers) && Object.keys(input.headers).length > 0);
  const args: Record<string, unknown> = { asResponse: true };
  if (hasHeaders) args.headers = headers;
  if (isRecord(input.query)) args.query = { ...input.query };
  if (
    methodName === "verifyPasskeyRegistration" ||
    methodName === "verifyPasskeyAuthentication" ||
    methodName === "deletePasskey" ||
    methodName === "updatePasskey"
  ) {
    args.body = isRecord(input.body) ? input.body : {};
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceSiweDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("siwe.facade.");
  const prefix = isFacade ? "siwe.facade." : "siwe.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    getSiweNonce: "getSiweNonce",
    nonce: "getSiweNonce",
    getNonce: "getNonce",
    verifySiweMessage: "verifySiweMessage",
    verify: "verifySiweMessage",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown siwe direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const hasHeaders =
    (typeof input.cookie === "string" && input.cookie.length > 0) ||
    (isRecord(input.headers) && Object.keys(input.headers).length > 0);
  const args: Record<string, unknown> = { asResponse: true };
  if (hasHeaders || methodName === "verifySiweMessage") args.headers = headers;
  if (methodName === "verifySiweMessage") {
    args.request = new Request("http://localhost/api/auth/siwe/verify", {
      method: "POST",
      headers,
    });
  }
  if (isRecord(input.query)) args.query = { ...input.query };
  if (isRecord(input.body)) {
    args.body = { ...input.body };
  } else if (methodName !== "verifySiweMessage") {
    args.body = {};
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceSsoDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("sso.facade.");
  const prefix = isFacade ? "sso.facade." : "sso.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    registerSSOProvider: "registerSSOProvider",
    register: "registerSSOProvider",
    listSSOProviders: "listSSOProviders",
    listProviders: "listSSOProviders",
    getSSOProvider: "getSSOProvider",
    getProvider: "getSSOProvider",
    updateSSOProvider: "updateSSOProvider",
    updateProvider: "updateSSOProvider",
    deleteSSOProvider: "deleteSSOProvider",
    deleteProvider: "deleteSSOProvider",
    requestDomainVerification: "requestDomainVerification",
    requestDomainVerificationEndpoint: "requestDomainVerification",
    verifyDomain: "verifyDomain",
    signInSSO: "signInSSO",
    signIn: "signInSSO",
    callbackSSO: "callbackSSO",
    callback: "callbackSSO",
    callbackSSOShared: "callbackSSOShared",
    callbackShared: "callbackSSOShared",
    spMetadata: "spMetadata",
    acsEndpoint: "acsEndpoint",
    acsEndpointPost: "acsEndpoint",
    sloEndpoint: "sloEndpoint",
    sloEndpointPost: "sloEndpoint",
    initiateSLO: "initiateSLO",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown sso direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  if (isRecord(input.headers)) {
    for (const [key, value] of Object.entries(input.headers)) {
      if (typeof value === "string") headers.set(key, value);
    }
  }
  const args: Record<string, unknown> = { asResponse: true, headers };
  if (isRecord(input.params)) args.params = { ...input.params };
  if (isRecord(input.query)) args.query = { ...input.query };
  if (isRecord(input.body)) args.body = { ...input.body };
  if (methodName === "callbackSSO") {
    const params = isRecord(input.params) ? input.params : {};
    if (typeof params.providerId !== "string" && typeof input.providerId === "string") {
      args.params = { providerId: input.providerId };
    }
  }
  if (
    methodName === "spMetadata" ||
    methodName === "acsEndpoint" ||
    methodName === "sloEndpoint" ||
    methodName === "initiateSLO"
  ) {
    if (!isRecord(args.params) && typeof input.providerId === "string") {
      args.params = { providerId: input.providerId };
    }
    if (methodName === "spMetadata") {
      const query = isRecord(input.query) ? { ...input.query } : {};
      if (typeof input.providerId === "string") query.providerId = input.providerId;
      args.query = query;
      delete args.params;
      delete args.body;
    } else if (methodName === "acsEndpoint" || methodName === "sloEndpoint") {
      const isPost =
        suffix.endsWith("Post") ||
        input.method === "POST" ||
        isRecord(input.body) ||
        (isRecord(input.headers) &&
          String(input.headers["content-type"] ?? "").includes("form"));
      args.method = isPost ? "POST" : "GET";
      if (!isPost) {
        const query = isRecord(input.query) ? { ...input.query } : {};
        if (isRecord(input.body)) {
          for (const [key, value] of Object.entries(input.body)) {
            if (typeof value === "string") query[key] = value;
          }
        }
        args.query = query;
        delete args.body;
      }
    }
  }
  if (
    methodName === "getSSOProvider" ||
    methodName === "listSSOProviders" ||
    methodName === "callbackSSO" ||
    methodName === "callbackSSOShared"
  ) {
    if (isRecord(input.query)) args.query = { ...input.query };
    if (typeof input.providerId === "string" && methodName === "getSSOProvider") {
      args.query = { ...(isRecord(args.query) ? args.query : {}), providerId: input.providerId };
    }
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    const location = response.headers.get("location") ?? "";
    if (status >= 300 && status < 400 && location.length > 0) {
      if (isFacade) {
        return { ok: true, redirect: true, location, headers: referenceSessionHeaderPairs(response) };
      }
      return {
        ok: true,
        redirect: true,
        status,
        location,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code = typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number"
        ? error.statusCode
        : error.status === "FOUND"
          ? 302
          : 500;
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (statusCode >= 300 && statusCode < 400) {
      const location = referenceErrorLocation(error) ?? "";
      if (isFacade) {
        return { ok: true, redirect: true, location, headers: errorHeaders };
      }
      return { ok: true, redirect: true, status: statusCode, location, headers: errorHeaders };
    }
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return { ok: false, status: statusCode, code, message, headers: errorHeaders };
  }
}

async function loadReferenceOAuthResourceModules(): Promise<{
  verifyAccessTokenRequest: (request: unknown, opts: Record<string, unknown>) => Promise<Record<string, unknown>>;
  requestToResourceInput: (request: Request) => Record<string, unknown>;
  createResourceServerChallenge: (
    error: unknown,
    resource: string | string[],
    opts?: Record<string, unknown>,
  ) => { statusCode?: number; status?: string; message?: string; body?: unknown; headers?: unknown } | undefined;
  oauthProviderResourceClient: (auth: unknown) => {
    getActions: () => {
      getProtectedResourceMetadata: (
        overrides: Record<string, unknown>,
        opts?: { externalScopes?: string[] },
      ) => Promise<Record<string, unknown>>;
    };
  };
}> {
  const cloneRoot = await pinnedCloneRoot();
  const cloneRequire = createRequire(
    resolve(cloneRoot, "packages/better-auth/package.json"),
  );
  const oauth2Entry = cloneRequire.resolve("better-auth/oauth2");
  const oauth2 = (await import(pathToFileURL(oauth2Entry).href)) as Record<
    string,
    unknown
  >;
  const providerEntry = resolve(cloneRoot, "packages/oauth-provider/dist/index.mjs");
  const provider = (await import(pathToFileURL(providerEntry).href)) as Record<
    string,
    unknown
  >;
  const clientResourceEntry = resolve(
    cloneRoot,
    "packages/oauth-provider/dist/client-resource.mjs",
  );
  const clientResource = (await import(
    pathToFileURL(clientResourceEntry).href
  )) as Record<string, unknown>;
  return {
    verifyAccessTokenRequest: oauth2.verifyAccessTokenRequest as never,
    requestToResourceInput: oauth2.requestToResourceInput as never,
    createResourceServerChallenge: provider.createResourceServerChallenge as never,
    oauthProviderResourceClient: clientResource.oauthProviderResourceClient as never,
  };
}

function referenceScimDateFields(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(referenceScimDateFields);
  if (!isRecord(value)) return value;
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (key === "expiresAt" && typeof entry === "string") {
      const parsed = new Date(entry);
      out[key] = Number.isNaN(parsed.getTime()) ? entry : parsed;
    } else {
      out[key] = referenceScimDateFields(entry);
    }
  }
  return out;
}

async function runReferenceScimDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  if (operation === "scim.direct.setDynamicCredentials") {
    const entries = Array.isArray(input.credentials) ? input.credentials : [];
    const now = Date.now();
    referenceScimDynamicState = entries
      .filter(isRecord)
      .map((entry) => ({
        ...entry,
        ...(typeof entry.expiresInSeconds === "number"
          ? { expiresAtMs: now + entry.expiresInSeconds * 1000 }
          : {}),
      }));
    return { ok: true, status: 200, value: { updated: referenceScimDynamicState.length } };
  }
  const isFacade = operation.startsWith("scim.facade.");
  const prefix = isFacade ? "scim.facade." : "scim.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    createSCIMManagedConnection: "createSCIMManagedConnection",
    listSCIMManagedConnections: "listSCIMManagedConnections",
    getSCIMManagedConnection: "getSCIMManagedConnection",
    rotateSCIMManagedCredential: "rotateSCIMManagedCredential",
    revokeSCIMManagedCredential: "revokeSCIMManagedCredential",
    decommissionSCIMManagedConnection: "decommissionSCIMManagedConnection",
    listSCIMManagedConnectionEvents: "listSCIMManagedConnectionEvents",
    decommissionSCIMConnection: "decommissionSCIMConnection",
    reconcileSCIMProjection: "reconcileSCIMProjection",
    createSCIMUser: "createSCIMUser",
    getSCIMUser: "getSCIMUser",
    listSCIMUsers: "listSCIMUsers",
    replaceSCIMUser: "replaceSCIMUser",
    patchSCIMUser: "patchSCIMUser",
    deleteSCIMUser: "deleteSCIMUser",
    createSCIMGroup: "createSCIMGroup",
    getSCIMGroup: "getSCIMGroup",
    listSCIMGroups: "listSCIMGroups",
    replaceSCIMGroup: "replaceSCIMGroup",
    patchSCIMGroup: "patchSCIMGroup",
    deleteSCIMGroup: "deleteSCIMGroup",
    getSCIMServiceProviderConfig: "getSCIMServiceProviderConfig",
    getSCIMSchemas: "getSCIMSchemas",
    getSCIMSchema: "getSCIMSchema",
    getSCIMResourceTypes: "getSCIMResourceTypes",
    getSCIMResourceType: "getSCIMResourceType",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown scim direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  if (isRecord(input.headers)) {
    for (const [key, value] of Object.entries(input.headers)) {
      if (typeof value === "string") headers.set(key, value);
    }
  }
  if (typeof input.token === "string" && input.token.length > 0) {
    headers.set("authorization", `Bearer ${input.token}`);
  }
  if (!headers.has("accept")) headers.set("accept", "application/scim+json");
  const args: Record<string, unknown> = { asResponse: true, headers };
  const params = isRecord(input.params)
    ? { ...input.params }
    : {};
  if (methodName === "getSCIMUser" || methodName === "replaceSCIMUser" ||
      methodName === "patchSCIMUser" || methodName === "deleteSCIMUser") {
    if (typeof params.userId !== "string" && typeof input.userId === "string") {
      params.userId = input.userId;
    }
  }
  if (methodName === "getSCIMGroup" || methodName === "replaceSCIMGroup" ||
      methodName === "patchSCIMGroup" || methodName === "deleteSCIMGroup") {
    if (typeof params.groupId !== "string" && typeof input.groupId === "string") {
      params.groupId = input.groupId;
    }
  }
  if (methodName === "getSCIMSchema") {
    if (typeof params.schemaId !== "string" && typeof input.schemaId === "string") {
      params.schemaId = input.schemaId;
    }
  }
  if (methodName === "getSCIMResourceType") {
    if (
      typeof params.resourceTypeId !== "string" &&
      typeof input.resourceTypeId === "string"
    ) {
      params.resourceTypeId = input.resourceTypeId;
    }
  }
  if (Object.keys(params).length > 0) args.params = params;
  if (isRecord(input.query)) args.query = { ...input.query };
  if (isRecord(input.body)) {
    args.body = referenceScimDateFields({ ...input.body });
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args)) as Response | Record<string, unknown>;
    let status = 200;
    let parsed: unknown = null;
    let headerPairs: Array<[string, string]> = [];
    if (response instanceof Response) {
      status = response.status;
      const text = await response.text();
      if (text.length > 0) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = text;
        }
      }
      headerPairs = referenceSessionHeaderPairs(response);
    } else {
      parsed = response === undefined ? null : response;
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const detail =
        typeof errorBody.detail === "string"
          ? errorBody.detail
          : typeof errorBody.message === "string"
            ? errorBody.message
            : "";
      const code =
        typeof errorBody.code === "string" ? errorBody.code : "";
      const message =
        typeof errorBody.message === "string" ? errorBody.message : detail;
      const scimType =
        typeof errorBody.scimType === "string" ? errorBody.scimType : undefined;
      if (isFacade) {
        return {
          ok: false,
          status,
          code,
          message,
          ...(detail ? { detail } : {}),
          ...(scimType ? { scimType } : {}),
        };
      }
      return {
        ok: false,
        status,
        code,
        message,
        ...(detail ? { detail } : {}),
        ...(scimType ? { scimType } : {}),
        headers: headerPairs,
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return { ok: true, status, value: parsed, headers: headerPairs };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number"
        ? error.statusCode
        : typeof error.status === "number"
          ? error.status
          : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const detail =
      typeof errorBody.detail === "string"
        ? errorBody.detail
        : typeof errorBody.message === "string"
          ? errorBody.message
          : "";
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : detail;
    const scimType =
      typeof errorBody.scimType === "string" ? errorBody.scimType : undefined;
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) {
      return {
        ok: false,
        status: statusCode,
        code,
        message,
        ...(detail ? { detail } : {}),
        ...(scimType ? { scimType } : {}),
      };
    }
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      ...(detail ? { detail } : {}),
      ...(scimType ? { scimType } : {}),
      headers: errorHeaders,
    };
  }
}

async function runReferenceOAuthResourceDirect(
  operation: string,
  input: Record<string, unknown>,
  getAuth: () => Record<string, unknown> | null,
): Promise<unknown> {
  const modules = await loadReferenceOAuthResourceModules();
  if (operation === "oauthResource.handler") {
    const resource = typeof input.resource === "string" ? input.resource : "";
    if (!resource) throw new Error("oauthResource.handler requires resource");
    const url = typeof input.url === "string" ? input.url : "";
    if (!url) throw new Error("oauthResource.handler requires url");
    const method = typeof input.method === "string" ? input.method : "GET";
    const headers = isRecord(input.headers)
      ? Object.fromEntries(
          Object.entries(input.headers).filter(
            (entry): entry is [string, string] => typeof entry[1] === "string",
          ),
        )
      : {};
    const request = new Request(url, { method, headers });
    const scopes = Array.isArray(input.scopes)
      ? input.scopes.filter((value): value is string => typeof value === "string")
      : undefined;
    const issuer = typeof input.issuer === "string" ? input.issuer : "";
    const jwksUrl = typeof input.jwksUrl === "string" ? input.jwksUrl : undefined;
    const verifyOptions: Record<string, unknown> = {
      issuer,
      audience: resource,
    };
    const verify: Record<string, unknown> = {
      verifyOptions,
      requiredScopes: scopes,
      jwksUrl,
    };
    if (isRecord(input.remoteVerify)) {
      verify.remoteVerify = { ...input.remoteVerify };
    }
    if (
      Array.isArray(input.dpopSigningAlgorithms) ||
      typeof input.dpopProofMaxAgeSeconds === "number"
    ) {
      verify.dpop = {
        ...(Array.isArray(input.dpopSigningAlgorithms)
          ? {
              signingAlgorithms: input.dpopSigningAlgorithms.filter(
                (value): value is string => typeof value === "string",
              ),
            }
          : {}),
        ...(typeof input.dpopProofMaxAgeSeconds === "number"
          ? { proofMaxAgeSeconds: input.dpopProofMaxAgeSeconds }
          : {}),
      };
    }
    try {
      const payload = await modules.verifyAccessTokenRequest(
        modules.requestToResourceInput(request),
        verify,
      );
      return {
        status: 200,
        body: JSON.stringify(payload),
        headers: [["content-type", "application/json"]],
      };
    } catch (error) {
      const challenge = modules.createResourceServerChallenge(
        error,
        resource,
        {
          request,
          ...(Array.isArray(input.dpopSigningAlgorithms)
            ? {
                dpopSigningAlgorithms: input.dpopSigningAlgorithms.filter(
                  (value): value is string => typeof value === "string",
                ),
              }
            : {}),
        },
      );
      if (!challenge) throw error;
      const headers = new Headers(challenge.headers as ConstructorParameters<typeof Headers>[0]);
      const pairs: Array<[string, string]> = [];
      headers.forEach((value, key) => pairs.push([key, value]));
      return {
        status: challenge.statusCode ?? 401,
        body: JSON.stringify(
          challenge.body ?? { message: challenge.message ?? "Unauthorized" },
        ),
        headers: pairs,
      };
    }
  }
  if (operation === "oauthResource.metadata") {
    const auth = getAuth();
    if (!auth) throw new Error("Reference peer is not initialized");
    const resource = typeof input.resource === "string" ? input.resource : "";
    if (!resource) throw new Error("oauthResource.metadata requires resource");
    const overrides = isRecord(input.overrides)
      ? { ...input.overrides }
      : {};
    const externalScopes = Array.isArray(input.externalScopes)
      ? input.externalScopes.filter(
          (value): value is string => typeof value === "string",
        )
      : undefined;
    const client = modules.oauthProviderResourceClient(auth);
    const actions = client.getActions();
    try {
      const metadata = await actions.getProtectedResourceMetadata(
        { ...overrides, resource },
        externalScopes !== undefined ? { externalScopes } : undefined,
      );
      return {
        status: 200,
        body: JSON.stringify(metadata),
        headers: [
          ["content-type", "application/json"],
          [
            "cache-control",
            "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400",
          ],
        ],
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        status: 400,
        body: JSON.stringify({ error: "invalid_request", error_description: message }),
        headers: [["content-type", "application/json"]],
      };
    }
  }
  throw new Error(`Unknown oauth-resource direct operation: ${operation}`);
}


async function runReferenceCimdMcpDirect(
  operation: string,
  input: Record<string, unknown>,
  profile: ReferenceProfile,
  localOrigin: string,
  getAuthApi: () => Record<string, unknown> | null,
): Promise<unknown> {
  if (operation.startsWith("cimd.")) {
    const isFacade = operation.startsWith("cimd.facade.");
    const suffix = isFacade
      ? operation.slice("cimd.facade.".length)
      : operation.slice("cimd.direct.".length);
    if (suffix === "validateMetadata") {
      const clientId = typeof input.client_id === "string" ? input.client_id : "";
      const document = input.document;
      const cimdModule = (await import(
        pathToFileURL(
          resolve(await pinnedCloneRoot(), "packages/cimd/dist/index.mjs"),
        ).href
      )) as {
        validateCimdMetadata: (
          clientId: string,
          raw: unknown,
          options?: Record<string, unknown>,
        ) => { valid: boolean; metadata?: unknown; error?: string };
      };
      const options: Record<string, unknown> = {};
      if (profile.cimd?.metadataProfile !== undefined) {
        options.metadataProfile = profile.cimd.metadataProfile;
      }
      if (profile.cimd?.originBoundFields !== undefined) {
        options.originBoundFields = profile.cimd.originBoundFields;
      }
      const result = cimdModule.validateCimdMetadata(clientId, document, options);
      if (result.valid) {
        return isFacade
          ? { ok: true, status: 200, value: result.metadata }
          : {
              ok: true,
              status: 200,
              value: result.metadata,
              headers: [["content-type", "application/json"]],
            };
      }
      return isFacade
        ? {
            ok: false,
            status: 400,
            code: "invalid_client",
            message: result.error ?? "invalid metadata document",
          }
        : {
            ok: false,
            status: 400,
            code: "invalid_client",
            message: result.error ?? "invalid metadata document",
            headers: [["content-type", "application/json"]],
          };
    }
    if (suffix === "resolveClient") {
      const clientId = typeof input.client_id === "string" ? input.client_id : "";
      const authApi = getAuthApi();
      if (!authApi) throw new Error("Reference peer is not initialized");
      const headers = new Headers();
      if (isRecord(input.headers)) {
        for (const [key, value] of Object.entries(input.headers)) {
          if (typeof value === "string") headers.append(key, value);
        }
      }
      if (typeof input.cookie === "string" && input.cookie.length > 0) {
        headers.set("cookie", input.cookie);
      }
      try {
        const value = await (
          authApi.getOAuthClientPublic as (args: Record<string, unknown>) => Promise<unknown>
        ).call(authApi, { query: { client_id: clientId }, headers });
        return isFacade
          ? { ok: true, status: 200, value }
          : {
              ok: true,
              status: 200,
              value,
              headers: [["content-type", "application/json"]],
            };
      } catch (error) {
        const statusCode =
          isRecord(error) && typeof error.statusCode === "number" ? error.statusCode : 500;
        const body = isRecord(error) && isRecord(error.body) ? error.body : {};
        const code = typeof body.code === "string" ? body.code : "";
        const message =
          typeof body.message === "string"
            ? body.message
            : typeof body.error_description === "string"
              ? body.error_description
              : error instanceof Error
                ? error.message
                : "";
        return isFacade
          ? { ok: false, status: statusCode, code, message }
          : { ok: false, status: statusCode, code, message, headers: [] };
      }
    }
    throw new Error(`Unknown cimd direct operation: ${operation}`);
  }
  if (operation.startsWith("mcp.")) {
    const isFacade = operation.startsWith("mcp.facade.");
    const suffix = isFacade
      ? operation.slice("mcp.facade.".length)
      : operation.slice("mcp.direct.".length);
    if (suffix === "metadata") {
      const mcpConfig = profile.mcp;
      if (!mcpConfig) throw new Error("Reference mcp is not configured");
      const resolve = (value: string): string => {
        const parsedOrigin = new URL(profile.origin);
        return value
          .replaceAll("{origin}", profile.origin)
          .replaceAll("{port}", parsedOrigin.port)
          .replaceAll("{host}", parsedOrigin.hostname);
      };
      const resource = resolve(mcpConfig.resource);
      const oauth = profile.oauthProvider;
      const scopes = oauth?.advertisedScopesSupported ?? oauth?.scopes ?? [];
      const resourceScopes = scopes.filter(
        (scope) =>
          !["openid", "profile", "email", "phone", "address", "offline_access"].includes(scope),
      );
      const metadata: Record<string, unknown> = {
        resource,
        authorization_servers: [`${profile.origin}${profile.basePath}`],
        bearer_methods_supported: ["header"],
        dpop_signing_alg_values_supported: [
          ...(oauth?.dpopSigningAlgorithms ?? ["EdDSA", "ES256", "ES512", "PS256", "RS256"]),
        ],
      };
      const configured = oauth?.resources?.find(
        (entry) =>
          (typeof entry === "string" ? entry : entry.identifier) === resource,
      );
      if (
        typeof configured === "object" &&
        configured !== null &&
        configured.dpopBoundAccessTokensRequired === true
      ) {
        metadata.dpop_bound_access_tokens_required = true;
      }
      if (resourceScopes.length > 0) metadata.scopes_supported = resourceScopes;
      return isFacade
        ? { ok: true, status: 200, value: metadata }
        : {
            ok: true,
            status: 200,
            value: metadata,
            headers: [["content-type", "application/json"]],
          };
    }
    if (suffix === "request") {
      if (!localOrigin) throw new Error("Reference peer is not initialized");
      const headers = new Headers();
      if (isRecord(input.headers)) {
        for (const [key, value] of Object.entries(input.headers)) {
          if (typeof value === "string") headers.append(key, value);
        }
      }
      if (typeof input.cookie === "string" && input.cookie.length > 0) {
        headers.set("cookie", input.cookie);
      }
      headers.set("content-type", "application/json");
      const mcpPath = profile.mcp?.path ?? "/mcp";
      const response = await fetch(`${localOrigin}${mcpPath}`, {
        method: "POST",
        headers,
        body: JSON.stringify(isRecord(input.body) ? input.body : {}),
      });
      const bodyText = await response.text();
      if (isFacade) {
        if (response.status >= 400) {
          let message = "";
          let code = "";
          try {
            const parsed: unknown = JSON.parse(bodyText);
            if (isRecord(parsed)) {
              if (isRecord(parsed.error) && typeof parsed.error.message === "string") {
                message = parsed.error.message;
              }
              if (typeof parsed.message === "string") message = parsed.message;
              if (typeof parsed.error === "string") code = parsed.error;
            }
          } catch {
            message = bodyText;
          }
          return { ok: false, status: response.status, code, message };
        }
        let value: unknown = null;
        try {
          value = JSON.parse(bodyText);
        } catch {
          value = bodyText;
        }
        return { ok: true, status: response.status, value };
      }
      const pairs: Array<[string, string]> = [];
      response.headers.forEach((value, key) => {
        pairs.push([key.toLowerCase(), value]);
      });
      return { status: response.status, body: bodyText, headers: pairs };
    }
    throw new Error(`Unknown mcp direct operation: ${operation}`);
  }
  throw new Error(`Unknown cimd/mcp direct operation: ${operation}`);
}

async function runReferenceOAuthProviderDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("oauthProvider.facade.");
  const prefix = isFacade
    ? "oauthProvider.facade."
    : "oauthProvider.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    adminCreateOAuthClient: "adminCreateOAuthClient",
    adminCreateOAuthResource: "adminCreateOAuthResource",
    adminDeleteOAuthResource: "adminDeleteOAuthResource",
    adminGetOAuthResource: "adminGetOAuthResource",
    adminLinkClientResource: "adminLinkClientResource",
    adminListOAuthResources: "adminListOAuthResources",
    adminUnlinkClientResource: "adminUnlinkClientResource",
    adminUpdateOAuthClient: "adminUpdateOAuthClient",
    adminUpdateOAuthResource: "adminUpdateOAuthResource",
    createOAuthClient: "createOAuthClient",
    deleteOAuthClient: "deleteOAuthClient",
    deleteOAuthConsent: "deleteOAuthConsent",
    getOAuthClient: "getOAuthClient",
    getOAuthClientPublic: "getOAuthClientPublic",
    getOAuthClientPublicPrelogin: "getOAuthClientPublicPrelogin",
    getOAuthClients: "getOAuthClients",
    getOAuthConsent: "getOAuthConsent",
    getOAuthConsents: "getOAuthConsents",
    getOAuthServerConfig: "getOAuthServerConfig",
    getOpenIdConfig: "getOpenIdConfig",
    oauth2Authorize: "oauth2Authorize",
    oauth2Consent: "oauth2Consent",
    oauth2Continue: "oauth2Continue",
    oauth2Token: "oauth2Token",
    oauth2UserInfo: "oauth2UserInfo",
    oauth2Introspect: "oauth2Introspect",
    oauth2Revoke: "oauth2Revoke",
    oauth2EndSession: "oauth2EndSession",
    oauth2EndSessionConfirmation: "oauth2EndSessionConfirmation",
    registerOAuthClient: "registerOAuthClient",
    rotateClientKeys: "rotateClientKeys",
    rotateClientSecret: "rotateClientSecret",
    updateOAuthClient: "updateOAuthClient",
    updateOAuthConsent: "updateOAuthConsent",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown oauth-provider direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const hasHeaders =
    (typeof input.cookie === "string" && input.cookie.length > 0) ||
    (isRecord(input.headers) && Object.keys(input.headers).length > 0);
  const args: Record<string, unknown> = { asResponse: true };
  if (hasHeaders) args.headers = headers;
  const queryMethods = new Set([
    "getOAuthClient",
    "getOAuthClientPublic",
    "getOAuthConsent",
  ]);
  const paramsMethods = new Set([
    "adminDeleteOAuthResource",
    "adminGetOAuthResource",
    "adminLinkClientResource",
    "adminUnlinkClientResource",
    "adminUpdateOAuthResource",
  ]);
  const bodyMethods = new Set([
    "adminCreateOAuthClient",
    "adminCreateOAuthResource",
    "adminUpdateOAuthClient",
    "createOAuthClient",
    "deleteOAuthClient",
    "deleteOAuthConsent",
    "getOAuthClientPublicPrelogin",
    "oauth2Consent",
    "oauth2Continue",
    "oauth2Token",
    "oauth2UserInfo",
    "oauth2Introspect",
    "oauth2Revoke",
    "oauth2EndSessionConfirmation",
    "registerOAuthClient",
    "rotateClientKeys",
    "rotateClientSecret",
    "updateOAuthClient",
    "updateOAuthConsent",
  ]);
  if (paramsMethods.has(methodName)) {
    const params = isRecord(input.params)
      ? input.params
      : isRecord(input.query)
        ? input.query
        : isRecord(input.body)
          ? input.body
          : {};
    args.params = { ...params };
    if (methodName === "adminUpdateOAuthResource") {
      args.body = isRecord(input.body) ? { ...input.body } : {};
    }
  } else if (queryMethods.has(methodName)) {
    const query = isRecord(input.query)
      ? input.query
      : isRecord(input.body)
        ? input.body
        : {};
    args.query = { ...query };
  } else if (bodyMethods.has(methodName)) {
    if (isRecord(input.body) || methodName !== "oauth2UserInfo") {
      args.body = isRecord(input.body) ? { ...input.body } : {};
    }
  } else if (methodName === "oauth2Authorize" || methodName === "oauth2EndSession") {
    if (isRecord(input.body)) args.body = { ...input.body };
    if (isRecord(input.query)) args.query = { ...input.query };
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code =
        typeof errorBody.code === "string"
          ? errorBody.code
          : typeof errorBody.error === "string"
            ? errorBody.error
            : "";
      const message =
        typeof errorBody.message === "string"
          ? errorBody.message
          : typeof errorBody.error_description === "string"
            ? errorBody.error_description
            : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code =
      typeof errorBody.code === "string"
        ? errorBody.code
        : typeof errorBody.error === "string"
          ? errorBody.error
          : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof errorBody.error_description === "string"
          ? errorBody.error_description
          : typeof error.message === "string"
            ? error.message
            : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceDeviceAuthorizationDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("deviceAuthorization.facade.");
  const prefix = isFacade
    ? "deviceAuthorization.facade."
    : "deviceAuthorization.direct.";
  const suffix = operation.startsWith(prefix)
    ? operation.slice(prefix.length)
    : "";
  const methodBySuffix: Record<string, string> = {
    deviceCode: "deviceCode",
    deviceAuthorization: "deviceCode",
    code: "deviceCode",
    deviceToken: "deviceToken",
    token: "deviceToken",
    deviceVerify: "deviceVerify",
    verify: "deviceVerify",
    deviceApprove: "deviceApprove",
    approve: "deviceApprove",
    deviceDeny: "deviceDeny",
    deny: "deviceDeny",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(
      `Unknown device-authorization direct operation: ${operation}`,
    );
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = referenceSessionHeaders(input);
  const hasHeaders =
    (typeof input.cookie === "string" && input.cookie.length > 0) ||
    (isRecord(input.headers) && Object.keys(input.headers).length > 0);
  const args: Record<string, unknown> = { asResponse: true };
  if (
    hasHeaders ||
    methodName === "deviceApprove" ||
    methodName === "deviceDeny"
  ) {
    args.headers = headers;
  }
  if (methodName === "deviceVerify") {
    if (isRecord(input.query)) args.query = { ...input.query };
    else if (isRecord(input.body)) args.query = { ...input.body };
    else args.query = {};
  } else {
    args.body = isRecord(input.body) ? { ...input.body } : {};
  }
  try {
    const response = (await (
      method as (input: Record<string, unknown>) => Promise<Response>
    ).call(authApi, args)) as Response;
    const status = response.status;
    const text = await response.text();
    let parsed: unknown = null;
    if (text.length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (status >= 400) {
      const errorBody = isRecord(parsed) ? parsed : {};
      const code =
        typeof errorBody.code === "string"
          ? errorBody.code
          : typeof errorBody.error === "string"
            ? errorBody.error
            : "";
      const message =
        typeof errorBody.message === "string"
          ? errorBody.message
          : typeof errorBody.error_description === "string"
            ? errorBody.error_description
            : "";
      if (isFacade) return { ok: false, status, code, message };
      return {
        ok: false,
        status,
        code,
        message,
        headers: referenceSessionHeaderPairs(response),
      };
    }
    if (isFacade) return { ok: true, status: 200, value: parsed };
    return {
      ok: true,
      status,
      value: parsed,
      headers: referenceSessionHeaderPairs(response),
    };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code =
      typeof errorBody.code === "string"
        ? errorBody.code
        : typeof errorBody.error === "string"
          ? errorBody.error
          : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof errorBody.error_description === "string"
          ? errorBody.error_description
          : typeof error.message === "string"
            ? error.message
            : "";
    const errorHeaders = referenceHeaderPairs(error.headers);
    if (isFacade) return { ok: false, status: statusCode, code, message };
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: errorHeaders,
    };
  }
}

async function runReferenceEmailOtpDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("emailOtp.facade.");
  const suffix = operation.startsWith("emailOtp.facade.")
    ? operation.slice("emailOtp.facade.".length)
    : operation.startsWith("emailOtp.direct.")
      ? operation.slice("emailOtp.direct.".length)
      : "";
  const methodBySuffix: Record<string, string> = {
    sendVerificationOTP: "sendVerificationOTP",
    sendVerification: "sendVerificationOTP",
    createVerificationOTP: "createVerificationOTP",
    getVerificationOTP: "getVerificationOTP",
    checkVerificationOTP: "checkVerificationOTP",
    check: "checkVerificationOTP",
    verifyEmailOTP: "verifyEmailOTP",
    verifyEmail: "verifyEmailOTP",
    signInEmailOTP: "signInEmailOTP",
    signIn: "signInEmailOTP",
    requestPasswordResetEmailOTP: "requestPasswordResetEmailOTP",
    requestPasswordReset: "requestPasswordResetEmailOTP",
    forgetPasswordEmailOTP: "forgetPasswordEmailOTP",
    forgetPassword: "forgetPasswordEmailOTP",
    resetPasswordEmailOTP: "resetPasswordEmailOTP",
    resetPassword: "resetPasswordEmailOTP",
    requestEmailChangeEmailOTP: "requestEmailChangeEmailOTP",
    requestEmailChange: "requestEmailChangeEmailOTP",
    changeEmailEmailOTP: "changeEmailEmailOTP",
    changeEmail: "changeEmailEmailOTP",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown email-otp direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const body = isRecord(input.body) ? input.body : {};
  const args: Record<string, unknown> = {
    headers,
  };
  if (methodName === "getVerificationOTP") {
    args.query = body;
  } else {
    args.body = body;
  }
  try {
    const value = await (
      method as (args: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, args);
    const rendered = value === undefined ? null : value;
    return isFacade
      ? { ok: true, status: 200, value: rendered }
      : { ok: true, status: 200, value: rendered, headers: [] };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: [],
    };
  }
}

async function runReferencePhoneNumberDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("phoneNumber.facade.");
  const suffix = operation.startsWith("phoneNumber.facade.")
    ? operation.slice("phoneNumber.facade.".length)
    : operation.startsWith("phoneNumber.direct.")
      ? operation.slice("phoneNumber.direct.".length)
      : "";
  const methodBySuffix: Record<string, string> = {
    signInPhoneNumber: "signInPhoneNumber",
    signIn: "signInPhoneNumber",
    sendPhoneNumberOTP: "sendPhoneNumberOTP",
    sendOtp: "sendPhoneNumberOTP",
    sendOTP: "sendPhoneNumberOTP",
    consumePhoneNumberOTP: "consumePhoneNumberOTP",
    consume: "consumePhoneNumberOTP",
    verifyPhoneNumber: "verifyPhoneNumber",
    verify: "verifyPhoneNumber",
    requestPasswordResetPhoneNumber: "requestPasswordResetPhoneNumber",
    requestPasswordReset: "requestPasswordResetPhoneNumber",
    resetPasswordPhoneNumber: "resetPasswordPhoneNumber",
    resetPassword: "resetPasswordPhoneNumber",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown phone-number direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const body = isRecord(input.body) ? input.body : {};
  try {
    const value = await (
      method as (args: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, { body, headers });
    const rendered = value === undefined ? null : value;
    return isFacade
      ? { ok: true, status: 200, value: rendered }
      : { ok: true, status: 200, value: rendered, headers: [] };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: [],
    };
  }
}

async function runReferenceTwoFactorDirect(
  authApi: Record<string, unknown>,
  operation: string,
  input: Record<string, unknown>,
): Promise<unknown> {
  const isFacade = operation.startsWith("twoFactor.facade.");
  const suffix = operation.startsWith("twoFactor.facade.")
    ? operation.slice("twoFactor.facade.".length)
    : operation.startsWith("twoFactor.direct.")
      ? operation.slice("twoFactor.direct.".length)
      : "";
  const methodBySuffix: Record<string, string> = {
    enable: "enableTwoFactor",
    disable: "disableTwoFactor",
    getTOTPURI: "getTOTPURI",
    verifyTOTP: "verifyTOTP",
    generateTOTP: "generateTOTP",
    sendOTP: "sendTwoFactorOTP",
    verifyOTP: "verifyTwoFactorOTP",
    verifyBackupCode: "verifyBackupCode",
    generateBackupCodes: "generateBackupCodes",
    viewBackupCodes: "viewBackupCodes",
  };
  const methodName = methodBySuffix[suffix];
  if (!methodName) {
    throw new Error(`Unknown two-factor direct operation: ${operation}`);
  }
  const method = authApi[methodName];
  if (typeof method !== "function") {
    throw new Error(`Reference ${methodName} API is unavailable`);
  }
  const headers = new Headers();
  if (typeof input.cookie === "string" && input.cookie.length > 0) {
    headers.set("cookie", input.cookie);
  }
  const body = isRecord(input.body) ? input.body : {};
  try {
    const value = await (
      method as (args: Record<string, unknown>) => Promise<unknown>
    ).call(authApi, { body, headers });
    const rendered = value === undefined ? null : value;
    return isFacade
      ? { ok: true, status: 200, value: rendered }
      : { ok: true, status: 200, value: rendered, headers: [] };
  } catch (error) {
    if (!isRecord(error)) throw error;
    const statusCode =
      typeof error.statusCode === "number" ? error.statusCode : 500;
    const errorBody = isRecord(error.body) ? error.body : {};
    const code = typeof errorBody.code === "string" ? errorBody.code : "";
    const message =
      typeof errorBody.message === "string"
        ? errorBody.message
        : typeof error.message === "string"
          ? error.message
          : "";
    return {
      ok: false,
      status: statusCode,
      code,
      message,
      headers: [],
    };
  }
}

function parseDnsServerAddress(
  raw: string,
): { host: string; port: number } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx < 0) return null;
    const host = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    const port = rest.startsWith(":") ? Number(rest.slice(1)) : 53;
    return host && Number.isInteger(port) && port >= 1 && port <= 65535
      ? { host, port }
      : null;
  }
  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx > 0 && trimmed.indexOf(":") === colonIdx) {
    const host = trimmed.slice(0, colonIdx);
    const port = Number(trimmed.slice(colonIdx + 1));
    return host && Number.isInteger(port) && port >= 1 && port <= 65535
      ? { host, port }
      : null;
  }
  return { host: trimmed, port: 53 };
}

function encodeDnsName(hostname: string): Buffer {
  const trimmed = hostname.trim().replace(/\.+$/, "");
  if (!trimmed) return Buffer.from([0]);
  const parts: Buffer[] = [];
  for (const label of trimmed.split(".")) {
    const bytes = Buffer.from(label, "ascii");
    if (bytes.length === 0 || bytes.length > 63) {
      throw new Error(`Invalid DNS label in ${hostname}`);
    }
    parts.push(Buffer.from([bytes.length]), bytes);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function skipDnsName(message: Buffer, offset: number): number {
  let cursor = offset;
  while (cursor < message.length) {
    const len = message[cursor]!;
    if (len === 0) return cursor + 1;
    if ((len & 0xc0) === 0xc0) {
      if (cursor + 2 > message.length) return -1;
      return cursor + 2;
    }
    cursor += 1 + len;
  }
  return -1;
}

function queryTxtOverUdp(
  hostname: string,
  host: string,
  port: number,
  timeoutMs = 5000,
): Promise<string[][]> {
  return new Promise((resolveTxt, rejectTxt) => {
    const txId = randomBytes(2).readUInt16BE(0);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txId, 0);
    header.writeUInt16BE(0x0100, 2); // standard query, recursion desired
    header.writeUInt16BE(1, 4); // QDCOUNT = 1
    let qname: Buffer;
    try {
      qname = encodeDnsName(hostname);
    } catch (error) {
      rejectTxt(error instanceof Error ? error : new Error(String(error)));
      return;
    }
    const qtail = Buffer.alloc(4);
    qtail.writeUInt16BE(16, 0); // TXT
    qtail.writeUInt16BE(1, 2); // IN
    const packet = Buffer.concat([header, qname, qtail]);

    const socket = createSocket(host.includes(":") ? "udp6" : "udp4");
    let settled = false;
    const finish = (err: Error | null, result?: string[][]): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // Already closed.
      }
      if (err) rejectTxt(err);
      else resolveTxt(result ?? []);
    };
    const timer = setTimeout(() => {
      const error = new Error(
        `queryTxt ETIMEOUT ${hostname}`,
      ) as NodeJS.ErrnoException;
      error.code = "ETIMEOUT";
      finish(error);
    }, timeoutMs);

    socket.on("error", (err) => {
      finish(err);
    });
    socket.on("message", (msg: Buffer) => {
      if (msg.length < 12 || msg.readUInt16BE(0) !== txId) return;
      const rcode = msg.readUInt16BE(2) & 0x0f;
      if (rcode === 3) {
        const error = new Error(
          `queryTxt ENOTFOUND ${hostname}`,
        ) as NodeJS.ErrnoException;
        error.code = "ENOTFOUND";
        finish(error);
        return;
      }
      if (rcode !== 0) {
        const error = new Error(
          `queryTxt ESERVFAIL ${hostname}`,
        ) as NodeJS.ErrnoException;
        error.code = "ESERVFAIL";
        finish(error);
        return;
      }
      const qdcount = msg.readUInt16BE(4);
      const ancount = msg.readUInt16BE(6);
      let cursor = 12;
      for (let q = 0; q < qdcount; q += 1) {
        cursor = skipDnsName(msg, cursor);
        if (cursor < 0 || cursor + 4 > msg.length) {
          finish(new Error(`Malformed DNS response for ${hostname}`));
          return;
        }
        cursor += 4;
      }
      const records: string[][] = [];
      for (let a = 0; a < ancount; a += 1) {
        cursor = skipDnsName(msg, cursor);
        if (cursor < 0 || cursor + 10 > msg.length) break;
        const type = msg.readUInt16BE(cursor);
        const rdlength = msg.readUInt16BE(cursor + 8);
        cursor += 10;
        if (cursor + rdlength > msg.length) break;
        if (type === 16) {
          const chunks: string[] = [];
          const end = cursor + rdlength;
          let pos = cursor;
          while (pos < end) {
            const len = msg[pos]!;
            pos += 1;
            if (pos + len > end) break;
            chunks.push(msg.subarray(pos, pos + len).toString("utf8"));
            pos += len;
          }
          records.push(chunks);
        }
        cursor += rdlength;
      }
      finish(null, records);
    });
    socket.send(packet, port, host, (err) => {
      if (err) finish(err);
    });
  });
}

function installBunDnsTxtShim(dnsResolver: string): void {
  const parsed = parseDnsServerAddress(dnsResolver);
  if (!parsed) return;
  // Bun 1.3.x's built-in node:dns/promises resolveTxt splits multi-chunk
  // RFC 1035 TXT records into separate arrays instead of string[][] chunks per
  // RR. Patch resolveTxt in this reference worker to query the local test DNS
  // peer directly over UDP per RFC 1035.
  const workerRequire = createRequire(import.meta.url);
  const cjsDnsPromises = workerRequire("node:dns/promises") as {
    resolveTxt: (hostname: string) => Promise<string[][]>;
  };
  const cjsDns = workerRequire("node:dns") as {
    promises?: { resolveTxt: (hostname: string) => Promise<string[][]> };
  };
  const patched = (hostname: string): Promise<string[][]> =>
    queryTxtOverUdp(hostname, parsed.host, parsed.port);
  cjsDnsPromises.resolveTxt = patched;
  if (cjsDns.promises) {
    cjsDns.promises.resolveTxt = patched;
  }
}

async function runReferenceWorker(): Promise<void> {
  const dnsResolver = process.env.BLOOD_TEST_DNS_RESOLVER;
  if (typeof dnsResolver === "string" && dnsResolver.length > 0) {
    setDnsServers([dnsResolver]);
    if (typeof process.versions.bun === "string") {
      installBunDnsTxtShim(dnsResolver);
    }
  }
  const send = (message: unknown): void => {
    if (process.send) process.send(message);
  };
  let pool: Pool | null = null;
  let server: Server | null = null;
  let authApi: Record<string, unknown> | null = null;
  let authRef: Record<string, unknown> | null = null;
  let internalAdapter: ReferenceInternalAdapter | null = null;
  let schema = "public";
  let activeProfile: ReferenceProfile | null = null;
  let referenceLocalOrigin = "";
  let envelopeCrypto: ReferenceCryptoModule | null = null;
  let purposeCrypto: ReferencePurposeCrypto | null = null;
  let joseModule: ReferenceJoseModule | null = null;
  let cookiesModule: ReferenceCookiesModule | null = null;
  let betterCallModule: ReferenceBetterCallModule | null = null;
  let credentialFixtureCookie: string | undefined;
  let authContextRef: Record<string, unknown> | null = null;
  let referenceFixtureConfig: ReferenceFixtureConfig | null = null;
  let lastOAuthState: unknown = null;
  let hibpIsPasswordCompromised:
    | ((password: string) => Promise<boolean>)
    | null = null;
  let secondaryStore: BunRedisSecondaryStorage | null = null;
  let shuttingDown = false;
  const baseFetch = globalThis.fetch.bind(globalThis);

  const resetState = async (): Promise<void> => {
    if (server) {
      const activeServer = server;
      server = null;
      await new Promise<void>((resolveClose) => {
        activeServer.close(() => resolveClose());
        activeServer.closeAllConnections();
      });
    }
    if (pool) {
      const activePool = pool;
      pool = null;
      await activePool.end().catch(() => {});
    }
    if (secondaryStore) {
      const activeSecondary = secondaryStore;
      secondaryStore = null;
      activeSecondary.close();
    }
    globalThis.fetch = baseFetch;
    authApi = null;
    authRef = null;
    internalAdapter = null;
    schema = "public";
    activeProfile = null;
    envelopeCrypto = null;
    purposeCrypto = null;
    joseModule = null;
    cookiesModule = null;
    betterCallModule = null;
    credentialFixtureCookie = undefined;
    authContextRef = null;
    referenceFixtureConfig = null;
    lastOAuthState = null;
    hibpIsPasswordCompromised = null;
  };

  const shutdown = async (code: number): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    await resetState().catch(() => {});
    process.exit(code);
  };
  process.once("disconnect", () => {
    void shutdown(0);
  });

  process.on("message", (message: unknown) => {
    void (async () => {
      if (!isRecord(message)) return;
      if (message.type === "shutdown") {
        await shutdown(0);
        return;
      }
      if (message.type === "reset") {
        try {
          await resetState();
          send({ type: "reset-done" });
        } catch (error) {
          send({
            type: "reset-error",
            message: error instanceof Error ? error.message : String(error),
          });
          await shutdown(1);
        }
        return;
      }
      if (message.type === "init") {
        try {
          if (isRecord(message.env)) {
            for (const key of Object.keys(process.env)) {
              if (!Object.prototype.hasOwnProperty.call(message.env, key)) {
                delete process.env[key];
              }
            }
            for (const [key, value] of Object.entries(message.env)) {
              if (typeof value === "string") process.env[key] = value;
            }
          }
          const config = message.profile;
          if (
            !isRecord(config) ||
            typeof message.databaseUrl !== "string" ||
            typeof message.cloneRoot !== "string"
          ) {
            throw new Error("Invalid reference worker initialization message");
          }
          validateReferenceProfile(config);
          await resetState();
          const workerConfig: WorkerConfig = {
            profile: config,
            databaseUrl: message.databaseUrl,
            cloneRoot: message.cloneRoot,
          };
          schema = workerConfig.profile.schema;
          activeProfile = workerConfig.profile;
          const cloneRequire = createRequire(
            resolve(
              workerConfig.cloneRoot,
              "packages/better-auth/package.json",
            ),
          );
          const { betterAuth } = (await import(
            pathToFileURL(cloneRequire.resolve("better-auth")).href
          )) as {
            betterAuth: (options: Record<string, unknown>) => {
              api: Record<string, unknown>;
              handler: unknown;
              $context?: Promise<{
                internalAdapter?: ReferenceInternalAdapter;
                socialProviders?: unknown[];
              }>;
            };
          };
          const cryptoEntry = cloneRequire.resolve("better-auth/crypto");
          const cryptoModule = (await import(
            pathToFileURL(cryptoEntry).href
          )) as ReferenceCryptoModule;
          const purposePath = resolve(dirname(cryptoEntry), "purpose.mjs");
          const purposeModule = (await import(
            pathToFileURL(purposePath).href
          )) as ReferencePurposeCrypto;
          const joseEntry = cloneRequire.resolve("jose");
          const joseLoaded = (await import(
            pathToFileURL(joseEntry).href
          )) as ReferenceJoseModule;
          const cookiesEntry = cloneRequire.resolve("better-auth/cookies");
          const cookiesLoaded = (await import(
            pathToFileURL(cookiesEntry).href
          )) as ReferenceCookiesModule;
          const betterCallEntry = cloneRequire.resolve("better-call");
          const betterCallLoaded = (await import(
            pathToFileURL(betterCallEntry).href
          )) as ReferenceBetterCallModule;
          envelopeCrypto = cryptoModule;
          purposeCrypto = purposeModule;
          joseModule = joseLoaded;
          cookiesModule = cookiesLoaded;
          betterCallModule = betterCallLoaded;
          const { toNodeHandler } = (await import(
            pathToFileURL(cloneRequire.resolve("better-auth/node")).href
          )) as {
            toNodeHandler: (
              auth: unknown,
            ) => (request: unknown, response: unknown) => Promise<void>;
          };
          pool = new Pool({
            connectionString: workerConfig.databaseUrl,
            max: 4,
          });
          pool.on("error", () => {});
          const database = databaseOption(
            pool,
            workerConfig.profile.schema,
            cloneRequire,
            workerConfig.profile.databaseCasing,
          );
          const options = applyReferenceOptionFixtures(
            referenceAuthOptions(workerConfig.profile, database),
          );
          if (workerConfig.profile.secondaryStorage !== undefined) {
            const sec = workerConfig.profile.secondaryStorage;
            secondaryStore = createBunRedisSecondaryStorage(
              sec.url,
              sec.keyPrefix ?? "better-auth:",
            );
            options.secondaryStorage = secondaryStore;
          }
          const baseLogger = isRecord(options.logger) ? options.logger : {};
          options.logger = {
            ...baseLogger,
            disabled: false,
            log(level: unknown, message: unknown) {
              if (
                level === "warn" &&
                typeof message === "string" &&
                message.includes("OAuth popup hands the session token")
              ) {
                send({
                  type: "effect",
                  effect: {
                    kind: "hook",
                    name: "oauthPopup.missingBearer",
                    data: { warning: "missing_bearer" },
                  },
                });
              }
            },
          };
          const effects = workerConfig.profile.effects;
          const hookFixtures: ProfileHookFixture[] = Array.isArray(
            effects?.hooks,
          )
            ? [...effects.hooks]
            : [];
          const deliveryFixtures: ProfileDeliveryFixture[] = Array.isArray(
            effects?.deliveries,
          )
            ? [...effects.deliveries]
            : [];
          if (hookFixtures.length > 0) {
            const userHookFixtures: Array<{ name: string }> = [];
            const verificationFixtures: ProfileHookFixture[] = [];
            for (const fixture of hookFixtures) {
              if (
                !isRecord(fixture) ||
                typeof fixture.hook !== "string" ||
                typeof fixture.name !== "string" ||
                fixture.name.length === 0
              ) {
                throw new Error("Unsupported hook fixture");
              }
              if (fixture.hook === "user.create.after") {
                userHookFixtures.push({ name: fixture.name });
              } else if (fixture.hook.startsWith("verification.")) {
                verificationFixtures.push(fixture);
              } else if (
                fixture.hook === "emailVerification.before" ||
                fixture.hook === "emailVerification.after"
              ) {
                // Attached to options.emailVerification below.
              } else if (fixture.hook === "onPasswordReset") {
                // Attached to options.emailAndPassword below.
              } else if (
                fixture.hook === "user.delete.before" ||
                fixture.hook === "user.delete.after"
              ) {
                // Attached to options.user.deleteUser below.
              } else {
                throw new Error("Unsupported hook fixture");
              }
            }
            const databaseHooks = isRecord(options.databaseHooks)
              ? { ...options.databaseHooks }
              : {};
            if (userHookFixtures.length > 0) {
              const userHooks = isRecord(databaseHooks.user)
                ? { ...databaseHooks.user }
                : {};
              const createHooks = isRecord(userHooks.create)
                ? { ...userHooks.create }
                : {};
              createHooks.after = async (user: unknown) => {
                for (const fixture of userHookFixtures) {
                  send({
                    type: "effect",
                    effect: {
                      kind: "hook",
                      name: fixture.name,
                      data: { user },
                    },
                  });
                }
              };
              userHooks.create = createHooks;
              databaseHooks.user = userHooks;
            }
            if (verificationFixtures.length > 0) {
              const verificationHooks = isRecord(databaseHooks.verification)
                ? { ...databaseHooks.verification }
                : {};
              const createHooks = isRecord(verificationHooks.create)
                ? { ...verificationHooks.create }
                : {};
              const createBefore = verificationFixtures.filter(
                (fixture) =>
                  fixture.hook === "verification.create.before",
              );
              if (createBefore.length > 0) {
                createHooks.before = async (verification: unknown) => {
                  if (isRecord(verification)) {
                    for (const fixture of createBefore) {
                      if (
                        !("vetoValue" in fixture) ||
                        fixture.vetoValue === undefined ||
                        verification.value === fixture.vetoValue
                      ) {
                        return false;
                      }
                    }
                  }
                  return { data: verification };
                };
              }
              const createAfter = verificationFixtures.filter(
                (fixture) =>
                  fixture.hook === "verification.create.after",
              );
              if (createAfter.length > 0) {
                createHooks.after = async (verification: unknown) => {
                  for (const fixture of createAfter) {
                    send({
                      type: "effect",
                      effect: {
                        kind: "hook",
                        name: fixture.name,
                        data: verificationHookData(verification),
                      },
                    });
                  }
                };
              }
              if (Object.keys(createHooks).length > 0) {
                verificationHooks.create = createHooks;
              }
              const updateHooks = isRecord(verificationHooks.update)
                ? { ...verificationHooks.update }
                : {};
              const updateBefore = verificationFixtures.filter(
                (fixture) =>
                  fixture.hook === "verification.update.before",
              );
              if (updateBefore.length > 0) {
                updateHooks.before = async (data: unknown) => {
                  const original: Record<string, unknown> = isRecord(data)
                    ? { ...data }
                    : {};
                  let actual: Record<string, unknown> = { ...original };
                  for (const fixture of updateBefore) {
                    if (
                      "vetoValue" in fixture &&
                      fixture.vetoValue !== undefined &&
                      organizationDataContains(original, fixture.vetoValue)
                    ) {
                      return false;
                    }
                    send({
                      type: "effect",
                      effect: {
                        kind: "hook",
                        name: fixture.name,
                        data: verificationHookData(original),
                      },
                    });
                    if ("data" in fixture && isRecord(fixture.data)) {
                      actual = { ...actual, ...fixture.data };
                    }
                  }
                  return { data: actual };
                };
              }
              const updateAfter = verificationFixtures.filter(
                (fixture) =>
                  fixture.hook === "verification.update.after",
              );
              if (updateAfter.length > 0) {
                updateHooks.after = async (verification: unknown) => {
                  for (const fixture of updateAfter) {
                    send({
                      type: "effect",
                      effect: {
                        kind: "hook",
                        name: fixture.name,
                        data: verificationHookData(verification),
                      },
                    });
                  }
                };
              }
              if (Object.keys(updateHooks).length > 0) {
                verificationHooks.update = updateHooks;
              }
              const deleteHooks = isRecord(verificationHooks.delete)
                ? { ...verificationHooks.delete }
                : {};
              const deleteBefore = verificationFixtures.filter(
                (fixture) =>
                  fixture.hook === "verification.delete.before",
              );
              if (deleteBefore.length > 0) {
                deleteHooks.before = async (verification: unknown) => {
                  if (isRecord(verification)) {
                    for (const fixture of deleteBefore) {
                      if (
                        !("vetoValue" in fixture) ||
                        fixture.vetoValue === undefined ||
                        verification.value === fixture.vetoValue
                      ) {
                        return false;
                      }
                    }
                  }
                  return true;
                };
              }
              const deleteAfter = verificationFixtures.filter(
                (fixture) =>
                  fixture.hook === "verification.delete.after",
              );
              if (deleteAfter.length > 0) {
                deleteHooks.after = async (verification: unknown) => {
                  for (const fixture of deleteAfter) {
                    send({
                      type: "effect",
                      effect: {
                        kind: "hook",
                        name: fixture.name,
                        data: verificationHookData(verification),
                      },
                    });
                  }
                };
              }
              if (Object.keys(deleteHooks).length > 0) {
                verificationHooks.delete = deleteHooks;
              }
              databaseHooks.verification = verificationHooks;
            }
            options.databaseHooks = databaseHooks;
          }
          const emailVerificationFixtures = deliveryFixtures.filter(
            (fixture) => fixture.delivery === "emailVerification",
          );
          const changeEmailConfirmationFixtures = deliveryFixtures.filter(
            (fixture) => fixture.delivery === "changeEmailConfirmation",
          );
          const resetPasswordFixtures = deliveryFixtures.filter(
            (fixture) => fixture.delivery === "resetPassword",
          );
          const deleteAccountFixtures = deliveryFixtures.filter(
            (fixture) => fixture.delivery === "deleteAccountVerification",
          );
          for (const fixture of deliveryFixtures) {
            if (
              !isRecord(fixture) ||
              (fixture.delivery !== "emailVerification" &&
                fixture.delivery !== "changeEmailConfirmation" &&
                fixture.delivery !== "resetPassword" &&
                fixture.delivery !== "deleteAccountVerification" &&
                fixture.delivery !== "delivery") ||
              typeof fixture.name !== "string" ||
              fixture.name.length === 0 ||
              (fixture.channel !== "email" && fixture.channel !== "sms")
            ) {
              throw new Error("Unsupported delivery fixture");
            }
            if (
              (fixture.delivery === "emailVerification" ||
                fixture.delivery === "changeEmailConfirmation" ||
                fixture.delivery === "resetPassword" ||
                fixture.delivery === "deleteAccountVerification") &&
              fixture.channel !== "email"
            ) {
              throw new Error("Unsupported delivery fixture");
            }
            if (
              fixture.delivery === "delivery" &&
              (typeof fixture.template !== "string" ||
                fixture.template.length === 0)
            ) {
              throw new Error("Unsupported delivery fixture");
            }
          }
          const beforeVerificationHooks = hookFixtures.filter(
            (fixture) => fixture.hook === "emailVerification.before",
          );
          const afterVerificationHooks = hookFixtures.filter(
            (fixture) => fixture.hook === "emailVerification.after",
          );
          if (
            emailVerificationFixtures.length > 0 ||
            beforeVerificationHooks.length > 0 ||
            afterVerificationHooks.length > 0
          ) {
            const emailVerification = isRecord(options.emailVerification)
              ? { ...options.emailVerification }
              : {};
            if (beforeVerificationHooks.length > 0) {
              emailVerification.beforeEmailVerification = async (
                user: unknown,
              ) => {
                for (const fixture of beforeVerificationHooks) {
                  send({
                    type: "effect",
                    effect: {
                      kind: "hook",
                      name: fixture.name,
                      data: { user },
                    },
                  });
                }
              };
            }
            if (afterVerificationHooks.length > 0) {
              emailVerification.afterEmailVerification = async (
                user: unknown,
              ) => {
                for (const fixture of afterVerificationHooks) {
                  send({
                    type: "effect",
                    effect: {
                      kind: "hook",
                      name: fixture.name,
                      data: { user },
                    },
                  });
                }
              };
            }
            if (emailVerificationFixtures.length > 0) {
              emailVerification.sendVerificationEmail = async (
                data: unknown,
              ) => {
                if (
                  !isRecord(data) ||
                  typeof data.url !== "string" ||
                  typeof data.token !== "string" ||
                  !isRecord(data.user)
                ) {
                  throw new Error("Invalid email verification fixture payload");
                }
                const target =
                  typeof data.user.email === "string" ? data.user.email : "";
                const template =
                  (emailVerificationFixtures[0] as { template?: string })
                    .template ?? "email.verification";
                if (workerConfig.profile.delivery !== undefined) {
                  await deliverProfileMessage(
                    workerConfig.profile,
                    {
                      channel: "email",
                      recipient: target,
                      template,
                      variables: {
                        name:
                          typeof data.user.name === "string"
                            ? data.user.name
                            : "",
                        email: target,
                        token: data.token,
                        link: data.url,
                        url: data.url,
                      },
                    },
                    process.env,
                  );
                }
                for (const fixture of emailVerificationFixtures) {
                  if (fixture.delivery !== "emailVerification") continue;
                  send({
                    type: "effect",
                    effect: {
                      kind: "delivery",
                      name: fixture.name,
                      channel: fixture.channel,
                      target,
                      url: data.url,
                      data: { token: data.token, user: data.user },
                    },
                  });
                }
              };
            }
            options.emailVerification = emailVerification;
          }
          if (changeEmailConfirmationFixtures.length > 0) {
            const userOptions = isRecord(options.user)
              ? { ...options.user }
              : {};
            const changeEmail = isRecord(userOptions.changeEmail)
              ? { ...userOptions.changeEmail }
              : {};
            changeEmail.sendChangeEmailConfirmation = async (
              data: unknown,
            ) => {
              if (
                !isRecord(data) ||
                typeof data.url !== "string" ||
                typeof data.token !== "string" ||
                typeof data.newEmail !== "string" ||
                !isRecord(data.user)
              ) {
                throw new Error(
                  "Invalid change-email confirmation fixture payload",
                );
              }
              const target =
                typeof data.user.email === "string" ? data.user.email : "";
              const template =
                (changeEmailConfirmationFixtures[0] as { template?: string })
                  .template ?? "email.change_email_confirmation";
              if (workerConfig.profile.delivery !== undefined) {
                await deliverProfileMessage(
                  workerConfig.profile,
                  {
                    channel: "email",
                    recipient: target,
                    template,
                    variables: {
                      name:
                        typeof data.user.name === "string"
                          ? data.user.name
                          : "",
                      email: target,
                      token: data.token,
                      link: data.url,
                      url: data.url,
                      newEmail: data.newEmail,
                    },
                  },
                  process.env,
                );
              }
              for (const fixture of changeEmailConfirmationFixtures) {
                if (fixture.delivery !== "changeEmailConfirmation") continue;
                send({
                  type: "effect",
                  effect: {
                    kind: "delivery",
                    name: fixture.name,
                    channel: fixture.channel,
                    target,
                    url: data.url,
                    data: {
                      token: data.token,
                      user: data.user,
                      newEmail: data.newEmail,
                    },
                  },
                });
              }
            };
            userOptions.changeEmail = changeEmail;
            options.user = userOptions;
          }
          const beforeDeleteHooks = hookFixtures.filter(
            (fixture) => fixture.hook === "user.delete.before",
          );
          const afterDeleteHooks = hookFixtures.filter(
            (fixture) => fixture.hook === "user.delete.after",
          );
          if (
            beforeDeleteHooks.length > 0 ||
            afterDeleteHooks.length > 0 ||
            deleteAccountFixtures.length > 0
          ) {
            const userOptions = isRecord(options.user)
              ? { ...options.user }
              : {};
            const deleteUser = isRecord(userOptions.deleteUser)
              ? { ...userOptions.deleteUser }
              : {};
            const matchesVeto = (
              fixture: ProfileHookFixture,
              user: unknown,
            ): boolean => {
              if (
                !("vetoValue" in fixture) ||
                fixture.vetoValue === undefined ||
                !isRecord(user)
              ) {
                return false;
              }
              return (
                user.id === fixture.vetoValue ||
                user.email === fixture.vetoValue
              );
            };
            const deleteBlocked = (): Error => {
              const failure = new Error("Deletion blocked");
              failure.name = "APIError";
              return Object.assign(failure, {
                status: "BAD_REQUEST",
                statusCode: 400,
                body: { message: "Deletion blocked", code: "DELETE_BLOCKED" },
                headers: {},
              });
            };
            if (beforeDeleteHooks.length > 0) {
              deleteUser.beforeDelete = async (user: unknown) => {
                for (const fixture of beforeDeleteHooks) {
                  if (matchesVeto(fixture, user)) throw deleteBlocked();
                  send({
                    type: "effect",
                    effect: {
                      kind: "hook",
                      name: fixture.name,
                      data: { user },
                    },
                  });
                }
              };
            }
            if (afterDeleteHooks.length > 0) {
              deleteUser.afterDelete = async (user: unknown) => {
                for (const fixture of afterDeleteHooks) {
                  if (matchesVeto(fixture, user)) throw deleteBlocked();
                  send({
                    type: "effect",
                    effect: {
                      kind: "hook",
                      name: fixture.name,
                      data: { user },
                    },
                  });
                }
              };
            }
            if (deleteAccountFixtures.length > 0) {
              deleteUser.sendDeleteAccountVerification = async (
                data: unknown,
              ) => {
                if (
                  !isRecord(data) ||
                  typeof data.url !== "string" ||
                  typeof data.token !== "string" ||
                  !isRecord(data.user)
                ) {
                  throw new Error(
                    "Invalid delete-account verification fixture payload",
                  );
                }
                const target =
                  typeof data.user.email === "string" ? data.user.email : "";
                const template =
                  (deleteAccountFixtures[0] as { template?: string })
                    .template ?? "email.delete_account";
                if (workerConfig.profile.delivery !== undefined) {
                  await deliverProfileMessage(
                    workerConfig.profile,
                    {
                      channel: "email",
                      recipient: target,
                      template,
                      variables: {
                        name:
                          typeof data.user.name === "string"
                            ? data.user.name
                            : "",
                        email: target,
                        token: data.token,
                        link: data.url,
                        url: data.url,
                      },
                    },
                    process.env,
                  );
                }
                for (const fixture of deleteAccountFixtures) {
                  if (
                    fixture.delivery !== "deleteAccountVerification"
                  ) {
                    continue;
                  }
                  send({
                    type: "effect",
                    effect: {
                      kind: "delivery",
                      name: fixture.name,
                      channel: fixture.channel,
                      target,
                      url: data.url,
                      data: { token: data.token, user: data.user },
                    },
                  });
                }
              };
            }
            userOptions.deleteUser = deleteUser;
            options.user = userOptions;
          }
          const passwordResetHooks = hookFixtures.filter(
            (fixture) => fixture.hook === "onPasswordReset",
          );
          if (resetPasswordFixtures.length > 0 || passwordResetHooks.length > 0) {
            const emailAndPassword = isRecord(options.emailAndPassword)
              ? { ...options.emailAndPassword }
              : {};
            if (resetPasswordFixtures.length > 0) {
              emailAndPassword.sendResetPassword = async (data: unknown) => {
                if (
                  !isRecord(data) ||
                  typeof data.url !== "string" ||
                  typeof data.token !== "string" ||
                  !isRecord(data.user)
                ) {
                  throw new Error("Invalid reset-password fixture payload");
                }
                const target =
                  typeof data.user.email === "string" ? data.user.email : "";
                const template =
                  (resetPasswordFixtures[0] as { template?: string })
                    .template ?? "email.reset_password";
                if (workerConfig.profile.delivery !== undefined) {
                  await deliverProfileMessage(
                    workerConfig.profile,
                    {
                      channel: "email",
                      recipient: target,
                      template,
                      variables: {
                        name:
                          typeof data.user.name === "string"
                            ? data.user.name
                            : "",
                        email: target,
                        token: data.token,
                        link: data.url,
                        url: data.url,
                      },
                    },
                    process.env,
                  );
                }
                for (const fixture of resetPasswordFixtures) {
                  if (fixture.delivery !== "resetPassword") continue;
                  send({
                    type: "effect",
                    effect: {
                      kind: "delivery",
                      name: fixture.name,
                      channel: fixture.channel,
                      target,
                      url: data.url,
                      data: { token: data.token, user: data.user },
                    },
                  });
                }
              };
            }
            if (passwordResetHooks.length > 0) {
              emailAndPassword.onPasswordReset = async (data: unknown) => {
                if (!isRecord(data) || !isRecord(data.user)) {
                  throw new Error("Invalid onPasswordReset fixture payload");
                }
                for (const fixture of passwordResetHooks) {
                  send({
                    type: "effect",
                    effect: {
                      kind: "hook",
                      name: fixture.name,
                      data: { user: data.user },
                    },
                  });
                }
              };
            }
            options.emailAndPassword = emailAndPassword;
          }
          const envValue = (name: string, label: string): string => {
            const value = process.env[name];
            if (!value || value.length === 0) {
              throw new Error(`Missing environment variable for ${label}`);
            }
            return value;
          };
          const rewrites: Array<[string, string]> = [];
          const oauthConfig = workerConfig.profile.oauth;
          if (oauthConfig) {
            const socialProviders: Record<string, Record<string, unknown>> = {};
            if (oauthConfig.github) {
              socialProviders.github = referenceSocialProviderOptions(
                "github",
                oauthConfig.github as unknown as Record<string, unknown>,
                envValue,
              );
              rewrites.push(
                ...referenceSocialRewrites(
                  "github",
                  oauthConfig.github as unknown as Record<string, unknown>,
                  envValue,
                ),
              );
            }
            for (const [id, providerConfig] of Object.entries(
              oauthConfig.providers ?? {},
            )) {
              socialProviders[id] = referenceSocialProviderOptions(
                id,
                providerConfig as unknown as Record<string, unknown>,
                envValue,
              );
              rewrites.push(
                ...referenceSocialRewrites(
                  id,
                  providerConfig as unknown as Record<string, unknown>,
                  envValue,
                ),
              );
            }
            if (Object.keys(socialProviders).length > 0) {
              options.socialProviders = {
                ...(isRecord(options.socialProviders)
                  ? options.socialProviders
                  : {}),
                ...socialProviders,
              };
            }
            const apiEntry = resolve(
              dirname(cloneRequire.resolve("better-auth")),
              "api/index.mjs",
            );
            const apiModule = (await import(pathToFileURL(apiEntry).href)) as {
              createAuthMiddleware: (fn: (ctx: any) => unknown) => unknown;
              addOAuthServerContext?: (values: Record<string, unknown>) => Promise<void>;
              getOAuthState?: () => Promise<unknown>;
            };
            const before = apiModule.createAuthMiddleware(async (ctx: any) => {
              if (
                ctx?.path === "/sign-in/social" &&
                oauthConfig.serverContext &&
                apiModule.addOAuthServerContext
              ) {
                await apiModule.addOAuthServerContext(oauthConfig.serverContext);
              }
            });
            const after = apiModule.createAuthMiddleware(async (ctx: any) => {
              if (
                typeof ctx?.path === "string" &&
                (ctx.path === "/callback/:id" || ctx.path.startsWith("/callback/")) &&
                apiModule.getOAuthState
              ) {
                const state = await apiModule.getOAuthState();
                if (state) lastOAuthState = state;
              }
            });
            const existingHooks = isRecord(options.hooks) ? options.hooks : {};
            options.hooks = { ...existingHooks, before, after };
          }
          const oneTapConfig = workerConfig.profile.oneTap;
          if (oneTapConfig) {
            const oneTapEntry = cloneRequire.resolve(
              "better-auth/plugins/one-tap",
            );
            const oneTapModule = (await import(
              pathToFileURL(oneTapEntry).href
            )) as {
              oneTap?: (options?: Record<string, unknown>) => unknown;
              default?: unknown;
            };
            const oneTapFactory =
              oneTapModule.oneTap ??
              (isRecord(oneTapModule.default) &&
              typeof oneTapModule.default.oneTap === "function"
                ? (oneTapModule.default.oneTap as (options?: Record<string, unknown>) => unknown)
                : undefined);
            if (typeof oneTapFactory !== "function") {
              throw new Error("Reference one-tap plugin is unavailable");
            }
            const pluginOptions: Record<string, unknown> = {};
            if (oneTapConfig.clientId) pluginOptions.clientId = oneTapConfig.clientId;
            if (oneTapConfig.disableSignUp !== undefined) {
              pluginOptions.disableSignUp = oneTapConfig.disableSignUp;
            }
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              oneTapFactory(pluginOptions),
            ];
          }
          const anonymousConfig = workerConfig.profile.anonymous;
          if (anonymousConfig) {
            const anonymousFactory =
              await loadReferenceAnonymousFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              anonymousFactory(
                referenceAnonymousPluginOptions(
                  anonymousConfig,
                  (effect) => send({ type: "effect", effect }),
                ),
              ),
            ];
          }
          const usernameConfig = workerConfig.profile.username;
          if (usernameConfig) {
            const usernameFactory =
              await loadReferenceUsernameFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              usernameFactory(referenceUsernamePluginOptions(usernameConfig)),
            ];
          }
          const emailOtpConfig = workerConfig.profile.emailOtp;
          if (emailOtpConfig) {
            const emailOtpFactory =
              await loadReferenceEmailOtpFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              emailOtpFactory(
                referenceEmailOtpPluginOptions(
                  emailOtpConfig,
                  workerConfig.profile,
                  (effect) => send({ type: "effect", effect }),
                ),
              ),
            ];
          }
          const phoneNumberConfig = workerConfig.profile.phoneNumber;
          if (phoneNumberConfig) {
            const phoneNumberFactory =
              await loadReferencePhoneNumberFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              phoneNumberFactory(
                referencePhoneNumberPluginOptions(
                  phoneNumberConfig,
                  workerConfig.profile,
                  (effect) => send({ type: "effect", effect }),
                ),
              ),
            ];
          }
          const magicLinkConfig = workerConfig.profile.magicLink;
          if (magicLinkConfig) {
            const magicLinkFactory =
              await loadReferenceMagicLinkFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              magicLinkFactory(
                referenceMagicLinkPluginOptions(
                  magicLinkConfig,
                  workerConfig.profile,
                  (effect) => send({ type: "effect", effect }),
                ),
              ),
            ];
          }
          const multiSessionConfig = workerConfig.profile.multiSession;
          if (multiSessionConfig) {
            const multiSessionFactory =
              await loadReferenceMultiSessionFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              multiSessionFactory(
                referenceMultiSessionPluginOptions(multiSessionConfig),
              ),
            ];
          }
          const lastLoginMethodConfig = workerConfig.profile.lastLoginMethod;
          if (lastLoginMethodConfig) {
            const lastLoginMethodFactory =
              await loadReferenceLastLoginMethodFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              lastLoginMethodFactory(
                referenceLastLoginMethodPluginOptions(lastLoginMethodConfig),
              ),
            ];
          }
          const customSessionConfig = workerConfig.profile.customSession;
          if (customSessionConfig && customSessionConfig.enabled) {
            const customSessionFactory =
              await loadReferenceCustomSessionFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              referenceCustomSessionPlugin(
                customSessionFactory,
                workerConfig.profile,
                options,
                customSessionConfig,
              ),
            ];
          }
          const twoFactorConfig = workerConfig.profile.twoFactor;
          if (twoFactorConfig) {
            const twoFactorFactory =
              await loadReferenceTwoFactorFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              twoFactorFactory(
                referenceTwoFactorPluginOptions(
                  twoFactorConfig,
                  workerConfig.profile,
                  (effect) => send({ type: "effect", effect }),
                ),
              ),
            ];
          }
          const organizationConfig = workerConfig.profile.organization;
          if (organizationConfig) {
            const organizationFactory =
              await loadReferenceOrganizationFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              organizationFactory(
                await referenceOrganizationPluginOptions(
                  organizationConfig,
                  cloneRequire,
                  workerConfig.profile,
                  (effect) => send({ type: "effect", effect }),
                ),
              ),
            ];
          }
          const adminConfig = workerConfig.profile.admin;
          if (adminConfig) {
            const adminFactory =
              await loadReferenceAdminFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              adminFactory(
                await referenceAdminPluginOptions(adminConfig, cloneRequire),
              ),
            ];
          }
          const genericOAuthConfig = workerConfig.profile.genericOAuth;
          if (genericOAuthConfig) {
            const built = await referenceGenericOAuthBuild(
              cloneRequire,
              genericOAuthConfig as unknown as Record<string, unknown>,
              envValue,
              send,
            );
            rewrites.push(...built.rewrites);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              built.factory({ config: built.configs }),
            ];
          }
          const oauthPopupConfig = workerConfig.profile.oauthPopup;
          if (oauthPopupConfig && oauthPopupConfig.enabled !== false) {
            const popupEntry = cloneRequire.resolve("better-auth/plugins");
            const popupModule = (await import(
              pathToFileURL(popupEntry).href
            )) as {
              oauthPopup?: () => unknown;
              default?: unknown;
            };
            const popupFactory =
              popupModule.oauthPopup ??
              (isRecord(popupModule.default) &&
              typeof popupModule.default.oauthPopup === "function"
                ? (popupModule.default.oauthPopup as () => unknown)
                : undefined);
            if (typeof popupFactory !== "function") {
              throw new Error("Reference oauth-popup plugin is unavailable");
            }
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [...existingPlugins, popupFactory()];
          }
          const oauthProxyConfig = workerConfig.profile.oauthProxy;
          if (oauthProxyConfig && oauthProxyConfig.enabled !== false) {
            const proxyEntry = cloneRequire.resolve(
              "better-auth/plugins/oauth-proxy",
            );
            const proxyModule = (await import(
              pathToFileURL(proxyEntry).href
            )) as {
              oAuthProxy?: (options?: Record<string, unknown>) => unknown;
              default?: unknown;
            };
            const proxyFactory =
              proxyModule.oAuthProxy ??
              (isRecord(proxyModule.default) &&
              typeof proxyModule.default.oAuthProxy === "function"
                ? (proxyModule.default.oAuthProxy as (
                    options?: Record<string, unknown>,
                  ) => unknown)
                : undefined);
            if (typeof proxyFactory !== "function") {
              throw new Error("Reference oauth-proxy plugin is unavailable");
            }
            const pluginOptions: Record<string, unknown> = {};
            if (oauthProxyConfig.currentURL !== undefined) {
              pluginOptions.currentURL = oauthProxyConfig.currentURL;
            }
            if (oauthProxyConfig.productionURL !== undefined) {
              pluginOptions.productionURL = oauthProxyConfig.productionURL;
            }
            if (oauthProxyConfig.maxAge !== undefined) {
              pluginOptions.maxAge = oauthProxyConfig.maxAge;
            }
            if (oauthProxyConfig.secretsEnv !== undefined) {
              const raw = envValue(
                oauthProxyConfig.secretsEnv,
                "oauth proxy versioned secrets",
              );
              const entries = raw.split(",").map((part, index) => {
                const trimmed = part.trim();
                const colon = trimmed.indexOf(":");
                if (colon <= 0) {
                  throw new Error(
                    `Invalid oauth proxy versioned secret entry at position ${index + 1}`,
                  );
                }
                const version = Number(trimmed.slice(0, colon).trim());
                const value = trimmed.slice(colon + 1).trim();
                if (
                  !Number.isSafeInteger(version) ||
                  version < 0 ||
                  value.length === 0
                ) {
                  throw new Error(
                    `Invalid oauth proxy versioned secret entry at position ${index + 1}`,
                  );
                }
                return [version, value] as const;
              });
              if (entries.length === 0) {
                throw new Error("oauth proxy versioned secrets must not be empty");
              }
              pluginOptions.secret = {
                keys: new Map(entries),
                currentVersion: entries[0]![0],
              };
            } else if (oauthProxyConfig.secretEnv !== undefined) {
              pluginOptions.secret = envValue(
                oauthProxyConfig.secretEnv,
                "oauth proxy secret",
              );
            } else if (oauthProxyConfig.secret !== undefined) {
              pluginOptions.secret = oauthProxyConfig.secret;
            }
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              proxyFactory(pluginOptions),
            ];
          }
          const captchaConfig = workerConfig.profile.captcha;
          const captchaSiteVerifyUrl = captchaConfig?.siteVerifyURLEnv
            ? envValue(
                captchaConfig.siteVerifyURLEnv,
                "captcha siteverify URL",
              )
            : undefined;
          if (captchaConfig) {
            const captchaFactory =
              await loadReferenceCaptchaFactory(cloneRequire);
            const pluginOptions: Record<string, unknown> = {
              provider: captchaConfig.provider,
              secretKey: captchaConfig.secretKey ?? "",
            };
            if (captchaConfig.endpoints !== undefined) {
              pluginOptions.endpoints = [...captchaConfig.endpoints];
            }
            if (captchaSiteVerifyUrl !== undefined) {
              pluginOptions.siteVerifyURLOverride = captchaSiteVerifyUrl;
            }
            if (captchaConfig.expectedAction !== undefined) {
              pluginOptions.expectedAction = captchaConfig.expectedAction;
            }
            if (captchaConfig.allowedHostnames !== undefined) {
              pluginOptions.allowedHostnames = [...captchaConfig.allowedHostnames];
            }
            if (captchaConfig.minScore !== undefined) {
              pluginOptions.minScore = captchaConfig.minScore;
            }
            if (captchaConfig.siteKey !== undefined) {
              pluginOptions.siteKey = captchaConfig.siteKey;
            }
            if (captchaConfig.provider === "vercel-botid") {
              const botId = captchaConfig.botId!;
              const timeoutMs = captchaConfig.timeoutMs ?? 10_000;
              pluginOptions.checkBotId = async (): Promise<
                Record<string, unknown>
              > => {
                if (botId.hang === true) {
                  await delay(timeoutMs);
                  throw new Error("Operation timed out");
                }
                if (botId.error !== undefined) {
                  throw new Error(botId.error);
                }
                return { ...(botId.verdict ?? { isBot: false }) };
              };
              const validation = botId.validation ?? "default";
              if (validation === "allow") {
                pluginOptions.validateRequest = () => true;
              } else if (validation === "deny") {
                pluginOptions.validateRequest = () => false;
              } else if (validation === "verified_bot") {
                pluginOptions.validateRequest = (ctx: unknown): boolean => {
                  const verification =
                    isRecord(ctx) && isRecord(ctx.verification)
                      ? ctx.verification
                      : {};
                  if (verification.isVerifiedBot !== true) return false;
                  if (
                    botId.verifiedBotName !== undefined &&
                    verification.verifiedBotName !== botId.verifiedBotName
                  ) {
                    return false;
                  }
                  if (
                    botId.verifiedBotCategory !== undefined &&
                    verification.verifiedBotCategory !==
                      botId.verifiedBotCategory
                  ) {
                    return false;
                  }
                  return true;
                };
              }
            }
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [...existingPlugins, captchaFactory(pluginOptions)];
          }
          const hibpConfig = workerConfig.profile.haveIBeenPwned;
          const hibpBaseUrl = hibpConfig?.endpointEnv
            ? envValue(hibpConfig.endpointEnv, "have-i-been-pwned endpoint")
            : undefined;
          if (hibpConfig) {
            const hibpModule =
              await loadReferenceHaveIBeenPwnedModule(cloneRequire);
            hibpIsPasswordCompromised = hibpModule.isPasswordCompromised;
            const pluginOptions: Record<string, unknown> = {};
            if (hibpConfig.enabled !== undefined) {
              pluginOptions.enabled = hibpConfig.enabled;
            }
            if (hibpConfig.customPasswordCompromisedMessage !== undefined) {
              pluginOptions.customPasswordCompromisedMessage =
                hibpConfig.customPasswordCompromisedMessage;
            }
            if (hibpConfig.paths !== undefined) {
              pluginOptions.paths = [...hibpConfig.paths];
            }
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              hibpModule.factory(pluginOptions),
            ];
          }
          const bearerConfig = workerConfig.profile.bearer;
          if (bearerConfig) {
            const bearerFactory = await loadReferenceBearerFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              bearerFactory(referenceBearerPluginOptions(bearerConfig)),
            ];
          }
          const oneTimeTokenConfig = workerConfig.profile.oneTimeToken;
          if (oneTimeTokenConfig) {
            const oneTimeTokenFactory =
              await loadReferenceOneTimeTokenFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              oneTimeTokenFactory(
                referenceOneTimeTokenPluginOptions(oneTimeTokenConfig),
              ),
            ];
          }
          const expoConfig = workerConfig.profile.expo;
          if (expoConfig) {
            const expoFactory = await loadReferenceExpoFactory();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              expoFactory(referenceExpoPluginOptions(expoConfig)),
            ];
          }
          const electronConfig = workerConfig.profile.electron;
          if (electronConfig) {
            const electronFactory = await loadReferenceElectronFactory();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              electronFactory(referenceElectronPluginOptions(electronConfig)),
            ];
          }
          const stripeConfig = workerConfig.profile.stripe;
          if (stripeConfig) {
            const { stripePlugin, StripeCtor } =
              await loadReferenceStripeFactory();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              stripePlugin(
                referenceStripePluginOptions(
                  stripeConfig,
                  StripeCtor,
                  (effect) => {
                    send({ type: "effect", effect: effect.effect ?? effect });
                  },
                ),
              ),
            ];
          }
          const i18nConfig = workerConfig.profile.i18n;
          if (i18nConfig) {
            const i18nFactory = await loadReferenceI18nFactory();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              i18nFactory(referenceI18nPluginOptions(i18nConfig)),
            ];
          }
          const openApiConfig = workerConfig.profile.openApi;
          if (openApiConfig) {
            const openApiFactory = await loadReferenceOpenApiFactory();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              openApiFactory(referenceOpenApiPluginOptions(openApiConfig)),
            ];
          }
          const testUtilsConfig: ProfileTestUtilsConfig | undefined =
            workerConfig.profile.testUtils;
          if (testUtilsConfig) {
            const testUtilsFactory = await loadReferenceTestUtilsFactory();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            const captureOTP = testUtilsConfig.captureOTP ?? false;
            options.plugins = [
              ...existingPlugins,
              wrapReferenceTestUtilsPlugin(
                testUtilsFactory({ captureOTP }),
                captureOTP,
              ),
            ];
          }
          const apiKeyConfig = workerConfig.profile.apiKey;
          if (apiKeyConfig) {
            const apiKeyFactory = await loadReferenceApiKeyFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            const args = referenceApiKeyPluginArgs(apiKeyConfig);
            options.plugins = [
              ...existingPlugins,
              apiKeyFactory(...args),
            ];
          }
          const jwtConfig = workerConfig.profile.jwt;
          if (jwtConfig) {
            const jwtFactory = await loadReferenceJwtFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              jwtFactory(referenceJwtPluginOptions(jwtConfig)),
            ];
          }
          const passkeyConfig = workerConfig.profile.passkey;
          if (passkeyConfig) {
            const passkeyFactory = await loadReferencePasskeyFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              passkeyFactory(referencePasskeyPluginOptions(passkeyConfig)),
            ];
          }
          const siweConfig = workerConfig.profile.siwe;
          if (siweConfig) {
            const siweFactory = await loadReferenceSiweFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              siweFactory(referenceSiwePluginOptions(siweConfig)),
            ];
          }
          const deviceAuthorizationConfig =
            workerConfig.profile.deviceAuthorization;
          if (deviceAuthorizationConfig) {
            const deviceAuthorizationFactory =
              deviceAuthorizationConfig.oauthProviderDeviceGrant
                ? await loadReferenceOAuthDeviceAuthorizationFactory(cloneRequire)
                : await loadReferenceDeviceAuthorizationFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              deviceAuthorizationFactory(
                referenceDeviceAuthorizationPluginOptions(
                  deviceAuthorizationConfig,
                  (effect) => send({ type: "effect", effect }),
                ),
              ),
            ];
          }
          const oauthProviderConfig = workerConfig.profile.oauthProvider;
          const mcpConfig = workerConfig.profile.mcp;
          const cimdConfig = workerConfig.profile.cimd;
          if (mcpConfig) {
            const mcpModule = await loadReferenceMcpModule();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              mcpModule.mcp(referenceMcpPluginOptions(oauthProviderConfig, mcpConfig)),
            ];
          } else if (oauthProviderConfig) {
            const oauthProviderFactory =
              await loadReferenceOAuthProviderFactory(cloneRequire);
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              oauthProviderFactory(
                referenceOAuthProviderPluginOptions(oauthProviderConfig),
              ),
            ];
          }
          if (cimdConfig) {
            const cimdModule = await loadReferenceCimdModule();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              cimdModule.cimd(referenceCimdPluginOptions(cimdConfig)),
            ];
          }
          const ssoConfig = workerConfig.profile.sso;
          if (ssoConfig) {
            const ssoFactory = await loadReferenceSsoFactory();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              ssoFactory(await referenceSsoPluginOptions(ssoConfig)),
            ];
          }
          const scimConfig = workerConfig.profile.scim;
          if (scimConfig) {
            const scimModule = await loadReferenceScimModule();
            const existingPlugins = Array.isArray(options.plugins)
              ? [...options.plugins]
              : [];
            options.plugins = [
              ...existingPlugins,
              referenceScimPlugin(scimModule, scimConfig),
            ];
          }
          // Test-only fetch routing: keep pinned provider sources and
          // behavior while directing requests to the controlled peer.
          if (
            rewrites.length > 0 ||
            captchaSiteVerifyUrl !== undefined ||
            hibpBaseUrl !== undefined
          ) {
            const originalFetch = globalThis.fetch.bind(globalThis);
            const hibpTimeoutMs = hibpConfig?.timeoutMs;
            const captchaTimeoutMs = captchaConfig?.timeoutMs;
            globalThis.fetch = ((
              input: string | URL | Request,
              init?: RequestInit,
            ): Promise<Response> => {
              const rawUrl =
                typeof input === "string"
                  ? input
                  : input instanceof URL
                    ? input.href
                    : input.url;
              let target = rawUrl;
              for (const [from, to] of rewrites) {
                if (
                  rawUrl === from ||
                  rawUrl.startsWith(`${from}?`) ||
                  rawUrl.startsWith(`${from}/`)
                ) {
                  const suffix = rawUrl.slice(from.length);
                  target =
                    to.includes("?") && suffix.startsWith("?")
                      ? `${to}&${suffix.slice(1)}`
                      : `${to}${suffix}`;
                  break;
                }
              }
              const isHibpRange = rawUrl.startsWith(
                "https://api.pwnedpasswords.com/range/",
              );
              if (
                target === rawUrl &&
                isHibpRange &&
                hibpBaseUrl !== undefined
              ) {
                target = `${hibpBaseUrl.replace(/\/+$/, "")}${rawUrl.slice(
                  "https://api.pwnedpasswords.com".length,
                )}`;
              }
              let timeoutMs = 0;
              if (
                captchaSiteVerifyUrl !== undefined &&
                rawUrl === captchaSiteVerifyUrl &&
                captchaTimeoutMs !== undefined &&
                captchaTimeoutMs < 10_000
              ) {
                timeoutMs = captchaTimeoutMs;
              }
              if (
                isHibpRange &&
                hibpBaseUrl !== undefined &&
                hibpTimeoutMs !== undefined
              ) {
                timeoutMs = hibpTimeoutMs;
              }
              const pending =
                target !== rawUrl
                  ? originalFetch(target, init)
                  : originalFetch(input, init);
              if (timeoutMs <= 0) return pending;
              return new Promise<Response>((resolveFetch, rejectFetch) => {
                const timer = setTimeout(() => {
                  rejectFetch(
                    new DOMException("The operation was aborted.", "AbortError"),
                  );
                }, timeoutMs);
                pending.then(
                  (response) => {
                    clearTimeout(timer);
                    resolveFetch(response);
                  },
                  (error: unknown) => {
                    clearTimeout(timer);
                    rejectFetch(error);
                  },
                );
              });
            }) as typeof fetch;
          }
          const auth = betterAuth(options);
          authApi = auth.api;
          authRef = auth as unknown as Record<string, unknown>;
          const authContext = await auth.$context;
          if (
            oauthConfig &&
            authContext?.socialProviders &&
            Array.isArray(authContext.socialProviders)
          ) {
            for (const provider of authContext.socialProviders as Array<
              Record<string, any>
            >) {
              const id = typeof provider.id === "string" ? provider.id : "";
              const cfg =
                id === "github"
                  ? (oauthConfig.github as unknown as Record<string, any> | undefined)
                  : (oauthConfig.providers?.[id] as unknown as Record<string, any> | undefined);
              if (!cfg) continue;
              if (cfg.issuer && id !== "gitlab" && id !== "paybin") {
                provider.issuer = cfg.issuer;
              }
              if (cfg.requiresIdTokenNonce) provider.requiresIdTokenNonce = true;
              if (cfg.authorizationEndpointEnv) {
                const configured = process.env[cfg.authorizationEndpointEnv];
                if (configured && typeof provider.createAuthorizationURL === "function") {
                  const original = provider.createAuthorizationURL as (
                    data: unknown,
                  ) => unknown;
                  provider.createAuthorizationURL = async (data: unknown) => {
                    const url = await original.call(provider, data);
                    const built = new URL(String(url));
                    const target = new URL(configured);
                    const out = new URL(`${target.origin}${target.pathname}`);
                    for (const [key, value] of built.searchParams) {
                      out.searchParams.append(key, value);
                    }
                    out.hash = built.hash;
                    return out;
                  };
                }
              }
            }
          }
          if (!authContext?.internalAdapter) {
            throw new Error("Reference internal adapter is unavailable");
          }
          authContextRef = authContext as unknown as Record<string, unknown>;
          internalAdapter = authContext.internalAdapter;
          const handler = toNodeHandler(auth);
          const mcpPath = mcpConfig?.path ?? "/mcp";
          let mcpGuard: ((request: Request) => Promise<Response>) | null = null;
          let mcpLocalOrigin = "";
          if (mcpConfig) {
            const mcpModule = await loadReferenceMcpModule();
            const issuer = `${workerConfig.profile.origin}${workerConfig.profile.basePath}`;
            const mcpName = mcpConfig.name ?? "bloody-auth-mcp";
            const mcpVersion = mcpConfig.version ?? "1.0.0";
            const requiredScopes = mcpConfig.requiredScopes;
            const challengeScopes = mcpConfig.challengeScopes;
            mcpGuard = (request: Request): Promise<Response> => {
              const protect = mcpModule.createMcpProtectedRequestHandler(
                {
                  issuer,
                  audience: mcpConfig.resource,
                  jwksUrl: `${mcpLocalOrigin}${workerConfig.profile.basePath}/jwks`,
                  ...(requiredScopes !== undefined ? { requiredScopes } : {}),
                  ...(challengeScopes !== undefined ? { challengeScopes } : {}),
                },
                async (verifiedRequest: Request, claims: Record<string, unknown>) => {
                  let bodyText = "";
                  try {
                    bodyText = await verifiedRequest.text();
                  } catch {
                    bodyText = "";
                  }
                  let parsed: Record<string, unknown> = {};
                  try {
                    const value: unknown = JSON.parse(bodyText || "{}");
                    if (isRecord(value)) parsed = value;
                  } catch {
                    return Response.json(
                      { jsonrpc: "2.0", error: { code: -32700, message: "Parse error" }, id: null },
                      { status: 400 },
                    );
                  }
                  const idValue = parsed.id === undefined ? null : parsed.id;
                  const method = typeof parsed.method === "string" ? parsed.method : "";
                  const result =
                    method === "tools/call"
                      ? { content: [{ type: "text", text: "guarded" }], isError: false }
                      : {
                          serverInfo: { name: mcpName, version: mcpVersion },
                          capabilities: { tools: {} },
                          claims,
                        };
                  return Response.json({ jsonrpc: "2.0", id: idValue, result });
                },
              );
              return protect(request);
            };
          }
          server = createServer((request, response) => {
            const run = async (): Promise<void> => {
              const requestUrl = new URL(request.url ?? "/", "http://127.0.0.1");
              if (mcpGuard && requestUrl.pathname === mcpPath) {
                const chunks: Buffer[] = [];
                for await (const chunk of request) {
                  chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                }
                const headers = new Headers();
                for (const [key, value] of Object.entries(request.headers)) {
                  if (Array.isArray(value)) {
                    for (const item of value) headers.append(key, item);
                  } else if (typeof value === "string") {
                    headers.append(key, value);
                  }
                }
                const bodyless = request.method === "GET" || request.method === "HEAD";
                const fetchRequest = new Request(`http://${request.headers.host ?? "127.0.0.1"}${request.url ?? "/"}`, {
                  method: request.method ?? "GET",
                  headers,
                  ...(bodyless ? {} : { body: Buffer.concat(chunks) }),
                });
                const protectedResponse = await mcpGuard(fetchRequest);
                const outHeaders: Record<string, string | string[]> = {};
                protectedResponse.headers.forEach((value, key) => {
                  outHeaders[key] = value;
                });
                const bodyBuffer = Buffer.from(await protectedResponse.arrayBuffer());
                response.writeHead(protectedResponse.status, outHeaders);
                response.end(bodyBuffer);
                return;
              }
              await handler(request, response);
            };
            Promise.resolve(run()).catch(() => {
              if (!response.headersSent) {
                response.writeHead(500, { "content-type": "text/plain" });
              }
              response.end();
            });
          });
          await new Promise<void>((resolveListen, rejectListen) => {
            server!.once("error", rejectListen);
            server!.listen(0, "127.0.0.1", () => resolveListen());
          });
          const address = server.address();
          if (!address || typeof address === "string") {
            throw new Error("Reference server did not bind to a TCP port");
          }
          const localOrigin = `http://127.0.0.1:${address.port}`;
          mcpLocalOrigin = localOrigin;
          referenceLocalOrigin = localOrigin;
          send({
            type: "ready",
            url: localOrigin,
          });
        } catch (error) {
          send({
            type: "init-error",
            message: error instanceof Error ? error.message : String(error),
          });
          await shutdown(1);
        }
        return;
      }
      if (message.type === "direct") {
        const id = message.id;
        if (
          typeof id !== "number" ||
          typeof message.operation !== "string" ||
          !isRecord(message.input)
        ) {
          if (typeof id === "number") {
            send({
              type: "result",
              id,
              ok: false,
              error: { name: "TypeError", message: "Invalid direct call" },
            });
          }
          return;
        }
        try {
          if (!pool || !authApi) {
            throw new Error("Reference peer is not initialized");
          }
          let value: unknown;
          if (message.operation === "fixture.tables") {
            const tableNames = new Set<string>(CORE_TABLES);
            if (activeProfile?.twoFactor !== undefined) {
              tableNames.add("twoFactor");
              if (activeProfile.twoFactor.twoFactorTable) {
                tableNames.add(activeProfile.twoFactor.twoFactorTable);
              }
            }
            if (activeProfile?.passkey !== undefined) {
              tableNames.add(
                activeProfile.passkey.schema?.passkey?.modelName ?? "passkey",
              );
            }
            if (activeProfile?.siwe !== undefined) {
              tableNames.add(
                activeProfile.siwe.schema?.walletAddress?.modelName ??
                  "walletAddress",
              );
            }
            if (activeProfile?.deviceAuthorization !== undefined) {
              tableNames.add(
                activeProfile.deviceAuthorization.schema?.deviceCode
                  ?.modelName ?? "deviceCode",
              );
            }
            if (activeProfile?.oauthProvider !== undefined) {
              const provider = activeProfile.oauthProvider;
              for (const model of [
                "oauthClient",
                "oauthConsent",
                "oauthClientAssertion",
                "oauthRefreshToken",
                "oauthAccessToken",
                "oauthResource",
                "oauthClientResource",
              ] as const) {
                tableNames.add(provider.schema?.[model]?.modelName ?? model);
              }
            }
            if (activeProfile?.sso !== undefined) {
              tableNames.add(
                activeProfile.sso.schema?.ssoProvider?.modelName ??
                  "ssoProvider",
              );
            }
            if (activeProfile?.organization !== undefined) {
              const org = activeProfile.organization;
              for (const model of ["organization", "member", "invitation"] as const) {
                tableNames.add(org.schema?.[model]?.modelName ?? model);
              }
              if (org.teams?.enabled) {
                for (const model of ["team", "teamMember"] as const) {
                  tableNames.add(org.schema?.[model]?.modelName ?? model);
                }
              }
              if (org.dynamicAccessControl?.enabled) {
                tableNames.add(
                  org.schema?.organizationRole?.modelName ?? "organizationRole",
                );
              }
            }
            const result = await pool.query(
              "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 AND table_name = ANY($2::text[]) ORDER BY table_name",
              [schema, [...tableNames]],
            );
            value = result.rows.map(
              (row: { table_name: string }) => row.table_name,
            );
          } else if (message.operation === "fixture.fail") {
            if (typeof message.input.message !== "string") {
              throw new Error("fixture.fail requires a string message");
            }
            throw new Error(message.input.message);
          } else if (
            message.operation === "delivery.deliver" ||
            message.operation === "delivery.transaction"
          ) {
            if (!activeProfile) {
              throw new Error("Reference peer is not initialized");
            }
            const emitEffect = (effect: unknown): void => {
              send({ type: "effect", effect });
            };
            try {
              if (message.operation === "delivery.deliver") {
                value = await runReferenceDelivery(
                  activeProfile,
                  message.input,
                  process.env,
                  emitEffect,
                );
              } else {
                if (!pool) {
                  throw new Error("Reference peer is not initialized");
                }
                value = await runReferenceDeliveryTransaction(
                  activeProfile,
                  message.input,
                  pool,
                  process.env,
                  emitEffect,
                );
              }
            } catch (error) {
              if (error instanceof DeliveryFixtureError) {
                const failure = new Error(error.message);
                failure.name = error.code;
                throw failure;
              }
              const failure = new Error("delivery request failed");
              failure.name = "delivery_failed";
              throw failure;
            }
          } else if (
            message.operation === "sessionCache.decode" ||
            message.operation === "accountCookie.set" ||
            message.operation === "accountCookie.get"
          ) {
            if (!activeProfile || !cookiesModule || !betterCallModule) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceSessionCacheDirect(
              activeProfile,
              message.operation,
              message.input,
              cookiesModule,
              betterCallModule,
            );
          } else if (
            message.operation === "jwtSign" ||
            message.operation === "jwtVerify" ||
            message.operation === "jose.rs256Verify" ||
            message.operation === "jweEncode" ||
            message.operation === "jweDecode"
          ) {
            if (!activeProfile || !envelopeCrypto || !joseModule) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceJoseDirect(
              activeProfile,
              message.operation,
              message.input,
              envelopeCrypto,
              joseModule,
            );
          } else if (
            message.operation === "seal" ||
            message.operation === "openSealed" ||
            message.operation === "sealPurpose" ||
            message.operation === "openPurpose"
          ) {
            if (
              !activeProfile ||
              !envelopeCrypto ||
              !purposeCrypto
            ) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runEnvelopeDirect(
              activeProfile,
              message.operation,
              message.input,
              envelopeCrypto,
              purposeCrypto,
            );
          } else if (
            message.operation === "saveVerification" ||
            message.operation === "findVerification" ||
            message.operation === "consumeVerification" ||
            message.operation === "updateVerification"
          ) {
            if (!internalAdapter) {
              throw new Error("Reference peer is not initialized");
            }
            const input = message.input;
            if (message.operation === "updateVerification") {
              const identifier = requiredVerificationString(input, "identifier");
              const rawData = isRecord(input.data) ? input.data : null;
              if (!rawData) {
                throw new Error("verification update requires data object");
              }
              const update: Record<string, unknown> = { ...rawData };
              for (const key of ["expiresAt", "createdAt", "updatedAt"]) {
                if (update[key] !== undefined) {
                  if (typeof update[key] !== "string") {
                    throw new Error(`verification update field ${key} must be a string`);
                  }
                  update[key] = new Date(update[key] as string);
                }
              }
              let row: ReferenceVerificationRow | null;
              try {
                row = await internalAdapter.updateVerificationByIdentifier(
                  identifier,
                  update,
                );
              } catch {
                throw new Error("verification operation failed");
              }
              value = verificationView(row);
            } else if (message.operation === "saveVerification") {
              const identifier = requiredVerificationString(input, "identifier");
              const valueText = requiredVerificationString(input, "value");
              const expiresAt = optionalVerificationDate(input, "expiresAt");
              if (!expiresAt) {
                throw new Error("verification requires string field expiresAt");
              }
              const data: Record<string, unknown> = {
                identifier,
                value: valueText,
                expiresAt,
              };
              if (input.id !== undefined) {
                if (typeof input.id !== "string") {
                  throw new Error("verification field id must be a string");
                }
                if (input.id.length > 0) data.id = input.id;
              }
              const createdAt = optionalVerificationDate(input, "createdAt");
              if (createdAt) data.createdAt = createdAt;
              const updatedAt = optionalVerificationDate(input, "updatedAt");
              if (updatedAt) data.updatedAt = updatedAt;
              let row: ReferenceVerificationRow | null;
              try {
                row =
                  await internalAdapter.createVerificationValue(data);
              } catch {
                throw new Error("verification operation failed");
              }
              value = verificationView(row);
            } else {
              const identifier = requiredVerificationString(input, "identifier");
              let row: ReferenceVerificationRow | null;
              try {
                row =
                  message.operation === "findVerification"
                    ? await internalAdapter.findVerificationValue(identifier)
                    : await internalAdapter.consumeVerificationValue(
                        identifier,
                      );
              } catch {
                throw new Error("verification operation failed");
              }
              value = verificationView(row);
            }
          } else if (
            message.operation === "email.direct.send" ||
            message.operation === "email.direct.verify" ||
            message.operation === "email.direct.change"
          ) {
            value = await runReferenceEmailDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            message.operation === "reset.direct.request" ||
            message.operation === "reset.direct.callback" ||
            message.operation === "reset.direct.password"
          ) {
            value = await runReferenceResetDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            message.operation === "user.direct.update" ||
            message.operation === "user.direct.updateSession" ||
            message.operation === "user.direct.delete" ||
            message.operation === "user.direct.deleteCallback" ||
            message.operation === "user.facade.update" ||
            message.operation === "user.facade.updateSession" ||
            message.operation === "user.facade.deleteCallback"
          ) {
            value = await runReferenceUserDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (message.operation === "oauth.fixture.last") {
            value = {
              tokens:
                referenceFixtureConfig?.lastTokens ?? null,
              profile:
                referenceFixtureConfig?.lastProfile ?? null,
            };
          } else if (message.operation === "registry.inventory") {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = referenceRegistryInventory(authApi);
          } else if (message.operation === "oauth.fixture.configure") {
            if (!authContextRef) {
              throw new Error("Reference auth context is unavailable");
            }
            referenceFixtureConfig = parseReferenceFixtureConfig(message.input);
            await installReferenceFixtureProvider(
              authContextRef,
              referenceFixtureConfig,
            );
            value = { ok: true };
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("multiSession.facade.") ||
              message.operation.startsWith("multiSession.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceMultiSessionDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("customSession.facade.") ||
              message.operation.startsWith("customSession.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceCustomSessionDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            message.operation ===
              "haveIBeenPwned.direct.isPasswordCompromised" ||
            message.operation ===
              "haveIBeenPwned.facade.isPasswordCompromised"
          ) {
            if (!hibpIsPasswordCompromised) {
              throw new Error(
                "Reference isPasswordCompromised is unavailable",
              );
            }
            const password =
              typeof message.input.password === "string"
                ? message.input.password
                : "";
            try {
              const compromised = await hibpIsPasswordCompromised(password);
              value = { ok: true, status: 200, value: compromised };
            } catch (error) {
              const statusCode =
                isRecord(error) && typeof error.statusCode === "number"
                  ? error.statusCode
                  : 500;
              const body =
                isRecord(error) && isRecord(error.body) ? error.body : {};
              value = {
                ok: false,
                status: statusCode,
                code: typeof body.code === "string" ? body.code : "",
                message:
                  typeof body.message === "string"
                    ? body.message
                    : error instanceof Error
                      ? error.message
                      : "",
                headers: [],
              };
            }
          } else if (message.operation === "additionalFields.declare") {
            if (!activeProfile) {
              throw new Error("Reference peer is not initialized");
            }
            value = {
              ok: true,
              status: 200,
              value: referenceAdditionalFieldsDeclarations(activeProfile),
            };
          } else if (message.operation === "lastLoginMethod.describe") {
            if (!activeProfile) {
              throw new Error("Reference peer is not initialized");
            }
            value = {
              ok: true,
              status: 200,
              value: referenceLastLoginMethodDescription(activeProfile),
            };
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("bearer.facade.") ||
              message.operation.startsWith("bearer.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceBearerDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("expo.facade.") ||
              message.operation.startsWith("expo.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceExpoDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("electron.facade.") ||
              message.operation.startsWith("electron.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceElectronDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("stripe.facade.") ||
              message.operation.startsWith("stripe.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceStripeDirect(
              authApi,
              message.operation,
              message.input,
              activeProfile?.origin ?? "http://127.0.0.1",
              activeProfile?.basePath ?? "/api/auth",
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("openApi.facade.") ||
              message.operation.startsWith("openApi.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceOpenApiDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            message.operation.startsWith("testUtils.")
          ) {
            if (!authContextRef) {
              throw new Error("Reference auth context is unavailable");
            }
            value = await runReferenceTestUtilsDirect(
              authContextRef as unknown as Record<string, unknown>,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("oneTimeToken.facade.") ||
              message.operation.startsWith("oneTimeToken.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceOneTimeTokenDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("apiKey.facade.") ||
              message.operation.startsWith("apiKey.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceApiKeyDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("jwt.facade.") ||
              message.operation.startsWith("jwt.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceJwtDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("passkey.facade.") ||
              message.operation.startsWith("passkey.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferencePasskeyDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("siwe.facade.") ||
              message.operation.startsWith("siwe.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceSiweDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("deviceAuthorization.facade.") ||
              message.operation.startsWith("deviceAuthorization.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceDeviceAuthorizationDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("oauthProvider.facade.") ||
              message.operation.startsWith("oauthProvider.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceOAuthProviderDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("cimd.") ||
              message.operation.startsWith("mcp."))
          ) {
            if (!activeProfile) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceCimdMcpDirect(
              message.operation,
              message.input,
              activeProfile,
              referenceLocalOrigin,
              () => authApi,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("sso.facade.") ||
              message.operation.startsWith("sso.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceSsoDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("scim.facade.") ||
              message.operation.startsWith("scim.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceScimDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            message.operation.startsWith("oauthResource.")
          ) {
            value = await runReferenceOAuthResourceDirect(
              message.operation,
              message.input,
              () => authRef,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("magicLink.facade.") ||
              message.operation.startsWith("magicLink.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceMagicLinkDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("emailOtp.facade.") ||
              message.operation.startsWith("emailOtp.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceEmailOtpDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("phoneNumber.facade.") ||
              message.operation.startsWith("phoneNumber.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferencePhoneNumberDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("twoFactor.facade.") ||
              message.operation.startsWith("twoFactor.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceTwoFactorDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("organization.facade.") ||
              message.operation.startsWith("organization.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceOrganizationDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("anonymous.facade.") ||
              message.operation.startsWith("anonymous.direct.") ||
              message.operation.startsWith("username.facade.") ||
              message.operation.startsWith("username.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceAccountDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            typeof message.operation === "string" &&
            (message.operation.startsWith("admin.facade.") ||
              message.operation.startsWith("admin.direct."))
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceAdminDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (message.operation === "access.authorize") {
            const cloneRequire = createRequire(
              resolve(
                await pinnedCloneRoot(),
                "packages/better-auth/package.json",
              ),
            );
            value = await runReferenceAccessDirect(
              cloneRequire,
              message.input,
            );
          } else if (
            message.operation === "linked.direct.linkSocial" ||
            message.operation === "linked.direct.signInSocial" ||
            message.operation === "linked.direct.callback" ||
            message.operation === "linked.direct.getAccessToken" ||
            message.operation === "linked.direct.refreshToken" ||
            message.operation === "linked.direct.accountInfo" ||
            message.operation === "linked.direct.listAccounts" ||
            message.operation === "linked.direct.unlinkAccount" ||
            message.operation === "linked.facade.listAccounts" ||
            message.operation === "linked.facade.linkSocial" ||
            message.operation === "linked.facade.unlinkAccount" ||
            message.operation === "linked.facade.accountInfo" ||
            message.operation === "linked.facade.getAccessToken" ||
            message.operation === "linked.facade.refreshToken" ||
            message.operation === "oneTap.facade.callback"
          ) {
            if (!authApi) {
              throw new Error("Reference peer is not initialized");
            }
            value = await runReferenceLinkedDirect(
              authApi,
              message.operation,
              message.input,
            );
          } else if (
            message.operation === "oauth.direct.state" ||
            message.operation === "oauth.direct.begin" ||
            message.operation === "oauth.direct.callback" ||
            message.operation === "oauth.direct.linkBegin" ||
            message.operation === "oauth.facade.begin" ||
            message.operation === "oauth.facade.callback" ||
            message.operation === "oauth.facade.callbackPost" ||
            message.operation === "oauth.facade.finish"
          ) {
            value = await runReferenceOAuthDirect(
              authApi,
              message.operation,
              message.input,
              () => lastOAuthState,
            );
          } else if (message.operation === "credentials.fixture") {
            credentialFixtureCookie =
              typeof message.input.cookie === "string" &&
              message.input.cookie.length > 0
                ? message.input.cookie
                : undefined;
            value = { status: true };
          } else if (
            message.operation === "setPassword" ||
            message.operation === "verifyPassword" ||
            message.operation === "changePassword"
          ) {
            value = await runReferenceCredentialDirect(
              authApi,
              message.operation,
              message.input,
              credentialFixtureCookie,
            );
          } else {
            if (
              !Object.prototype.hasOwnProperty.call(
                authApi,
                message.operation,
              )
            ) {
              throw new Error(
                `Unknown direct operation: ${message.operation}`,
              );
            }
            const operation = authApi[message.operation];
            if (typeof operation !== "function") {
              throw new Error(
                `Unknown direct operation: ${message.operation}`,
              );
            }
            const input: Record<string, unknown> = { ...message.input };
            if (
              input.headers !== undefined &&
              !(input.headers instanceof Headers)
            ) {
              input.headers = new Headers(
                input.headers as ConstructorParameters<typeof Headers>[0],
              );
            }
            value = await (
              operation as (
                input: Record<string, unknown>,
              ) => Promise<unknown>
            ).call(authApi, input);
          }
          send({
            type: "result",
            id,
            ok: true,
            value: value === undefined ? null : value,
          });
        } catch (error) {
          send({
            type: "result",
            id,
            ok: false,
            error: {
              name: error instanceof Error ? error.name : "Error",
              message: error instanceof Error ? error.message : String(error),
            },
          });
        }
      }
    })();
  });
}

if (process.env.BLOODY_REFERENCE_WORKER === "1" && process.send) {
  void runReferenceWorker();
}
