import { spawn, type ChildProcess } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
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
} from "./peer-common.js";
import { livePeers, type Peer, type PeerEffectListener } from "./peer.js";
import {
  parseDeliveryConfig,
  parseOAuthConfig,
  parseGenericOAuthConfig,
  parseOneTapConfig,
  parseOAuthPopupConfig,
  parseOAuthProxyConfig,
  parseExpoConfig,
  parseElectronConfig,
  parseStripeConfig,
  parseI18nConfig,
  parseOpenApiConfig,
  parseBearerConfig,
  parseOneTimeTokenConfig,
  parseApiKeyConfig,
  parseJwtConfig,
  parsePasskeyConfig,
  parseSiweConfig,
  parseDeviceAuthorizationConfig,
  parseOAuthProviderConfig,
  parseMcpConfig,
  parseCimdConfig,
  parseSsoConfig,
  parseScimConfig,
  type ProfileApiKeyConfiguration,
  parseTwoFactorConfig,
  parseOrganizationConfig,
  parseAdminConfig,
  parseAnonymousConfig,
  parseUsernameConfig,
  parseEmailOtpConfig,
  parseMagicLinkConfig,
  parsePhoneNumberConfig,
  parseMultiSessionConfig,
  parseLastLoginMethodConfig,
  parseCustomSessionConfig,
  parseCaptchaConfig,
  parseHaveIBeenPwnedConfig,
  resolvedUsernameNormalization,
  validateOrganizationDeliveryConsistency,
  type ProfileDeliveryFixture,
  type ProfileOAuthProvider,
  type ProfileOneTapConfig,
  type ProfileHookFixture,
  parseSyntheticKeys,
  parseVerificationStoreIdentifier,
  validateGenerateIdOption,
  validateProfileDeliveryConsistency,
  type GenerateIdFixture,
  type NormalizedVerificationStoreIdentifier,
  type Profile,
} from "./profile.js";
import { ensureBloodHosts } from "./probes.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");
const READY_TIMEOUT_MS = 30_000;
const DIRECT_TIMEOUT_MS = 15_000;
const SHUTDOWN_GRACE_MS = 6_000;

export type BloodHostMode = "embedded" | "standalone";

type ReadyMessage = {
  kind: "ready";
  url: string;
  readyUrl: string;
};

type ExitInfo = {
  code: number | null;
  signal: NodeJS.Signals | null;
};

type SpawnedProcess = {
  child: ChildProcess;
  writeLine(line: string): Promise<void>;
  waitForReady(timeoutMs: number): Promise<ReadyMessage>;
  onMessage(listener: (value: unknown) => void): () => void;
  stderr(): string;
  isExited(): boolean;
  exitInfo(): Promise<ExitInfo>;
};

function requireRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value;
}

function rejectUnknownKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(value)) {
    if (!allowedSet.has(key)) {
      throw new Error(`Blood host does not support profile option ${label}.${key}`);
    }
  }
}

function stringArray(value: unknown, label: string): string[] {
  if (!Array.isArray(value)) {
    throw new Error(`${label} must be a string array`);
  }
  return value.map((entry, index) => {
    if (typeof entry !== "string" || entry.length === 0) {
      throw new Error(`${label}[${index}] must be a non-empty string`);
    }
    return entry;
  });
}

function positiveInteger(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value <= 0
  ) {
    throw new Error(`${label} must be a positive integer`);
  }
  return value;
}

function nonNegativeInteger(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isInteger(value) ||
    value < 0
  ) {
    throw new Error(`${label} must be a non-negative integer`);
  }
  return value;
}

type HostPolicyOptions = {
  rateLimitEnabled: boolean;
  rateLimitStorage: "memory" | "database" | "secondary-storage";
  rateLimitWindow: number;
  rateLimitMax: number;
  rateLimitRules: Array<{
    pattern: string;
    enabled: boolean;
    windowSeconds: number;
    maxRequests: number;
  }>;
  trustedOrigins: string[];
  trustedProxies: string[];
  ipAddressHeaders: string[];
  ipv6Subnet: number;
  disableIpTracking: boolean;
  disableOriginCheck: boolean;
  disableCsrfCheck: boolean;
  disableCsrfCheckExplicit: boolean;
  trustedProxyHeaders: boolean;
  appName: string;
  disabledPaths: string[];
  skipTrailingSlashes: boolean;
  defaultFindManyLimit: number;
  databaseJoins: boolean;
  crossSubDomainAdditionalCookies: string[];
  databaseCasing: "camel" | "snake";
  baseUrlAllowedHosts: string[];
  baseUrlFallback: string;
  baseUrlProtocol: "" | "auto" | "http" | "https";
};

function hostPolicyOptions(profile: Profile): HostPolicyOptions {
  const options = profile.options as Record<string, unknown>;
  const supported = [
    "emailAndPassword",
    "emailVerification",
    "session",
    "user",
    "account",
    "verification",
    "logger",
    "telemetry",
    "trustedOrigins",
    "rateLimit",
    "advanced",
    "onAPIError",
    "appName",
    "disabledPaths",
    "baseURL",
    "database",
  ];
  for (const key of Object.keys(options)) {
    if (key === "plugins") continue;
    if (!supported.includes(key)) {
      throw new Error(`Blood host does not support profile option ${key}`);
    }
  }
  const result: HostPolicyOptions = {
    rateLimitEnabled: false,
    rateLimitStorage: "memory",
    rateLimitWindow: 10,
    rateLimitMax: 100,
    rateLimitRules: [],
    trustedOrigins: [],
    trustedProxies: [],
    ipAddressHeaders: ["x-forwarded-for"],
    ipv6Subnet: 64,
    disableIpTracking: false,
    disableOriginCheck: false,
    disableCsrfCheck: false,
    disableCsrfCheckExplicit: false,
    trustedProxyHeaders: false,
    appName: "Better Auth",
    disabledPaths: [],
    skipTrailingSlashes: false,
    defaultFindManyLimit: 100,
    databaseJoins: false,
    crossSubDomainAdditionalCookies: [],
    databaseCasing: "camel",
    baseUrlAllowedHosts: [],
    baseUrlFallback: "",
    baseUrlProtocol: "",
  };

  if (options.appName !== undefined) {
    if (
      typeof options.appName !== "string" ||
      options.appName.length > 256 ||
      /[\u0000-\u001f\u007f]/.test(options.appName)
    ) {
      throw new Error("options.appName must be a bounded printable string");
    }
    if (options.appName.length > 0) {
      result.appName = options.appName;
    }
  }

  if (options.disabledPaths !== undefined) {
    const paths = stringArray(options.disabledPaths, "options.disabledPaths");
    for (const p of paths) {
      if (!p.startsWith("/") || /[\s\u0000-\u001f\u007f]/.test(p)) {
        throw new Error(`options.disabledPaths entry is invalid: ${p}`);
      }
    }
    result.disabledPaths = paths;
  }

  if (profile.databaseCasing !== undefined) {
    if (
      profile.databaseCasing !== "camel" &&
      profile.databaseCasing !== "snake"
    ) {
      throw new Error("options.database.casing must be camel or snake");
    }
    result.databaseCasing = profile.databaseCasing;
  } else if (options.database !== undefined) {
    const database = requireRecord(options.database, "options.database");
    rejectUnknownKeys(database, ["casing"], "options.database");
    if (database.casing !== undefined) {
      if (database.casing !== "camel" && database.casing !== "snake") {
        throw new Error("options.database.casing must be camel or snake");
      }
      result.databaseCasing = database.casing;
    }
  }

  const rawDynamicBaseURL =
    profile.dynamicBaseURL !== undefined
      ? profile.dynamicBaseURL
      : options.baseURL !== undefined && typeof options.baseURL !== "string"
        ? options.baseURL
        : undefined;
  if (rawDynamicBaseURL !== undefined) {
    const baseURL = requireRecord(rawDynamicBaseURL, "options.baseURL");
    rejectUnknownKeys(
      baseURL,
      ["allowedHosts", "fallback", "protocol"],
      "options.baseURL",
    );
    const allowedHosts = stringArray(
      baseURL.allowedHosts,
      "options.baseURL.allowedHosts",
    );
    if (allowedHosts.length === 0) {
      throw new Error("options.baseURL.allowedHosts cannot be empty");
    }
    result.baseUrlAllowedHosts = allowedHosts;
    if (baseURL.fallback !== undefined) {
      if (
        typeof baseURL.fallback !== "string" ||
        baseURL.fallback.length === 0
      ) {
        throw new Error("options.baseURL.fallback must be a non-empty URL");
      }
      const parsed = new URL(baseURL.fallback);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("options.baseURL.fallback must use http or https");
      }
      result.baseUrlFallback = baseURL.fallback;
    }
    if (baseURL.protocol !== undefined) {
      if (
        baseURL.protocol !== "auto" &&
        baseURL.protocol !== "http" &&
        baseURL.protocol !== "https"
      ) {
        throw new Error(
          "options.baseURL.protocol must be auto, http, or https",
        );
      }
      result.baseUrlProtocol = baseURL.protocol;
    }
  }

  if (options.trustedOrigins !== undefined) {
    result.trustedOrigins = stringArray(
      options.trustedOrigins,
      "options.trustedOrigins",
    );
  }

  if (options.rateLimit !== undefined) {
    const rateLimit = requireRecord(options.rateLimit, "options.rateLimit");
    rejectUnknownKeys(
      rateLimit,
      [
        "enabled",
        "storage",
        "window",
        "max",
        "customRules",
        "modelName",
        "fields",
      ],
      "options.rateLimit",
    );
    if (rateLimit.enabled !== undefined) {
      if (typeof rateLimit.enabled !== "boolean") {
        throw new Error("options.rateLimit.enabled must be a boolean");
      }
      result.rateLimitEnabled = rateLimit.enabled;
    }
    if (rateLimit.storage !== undefined) {
      if (
        rateLimit.storage === "memory" ||
        rateLimit.storage === "database" ||
        rateLimit.storage === "secondary-storage"
      ) {
        result.rateLimitStorage = rateLimit.storage;
      } else {
        throw new Error(
          "options.rateLimit.storage must be memory, database, or secondary-storage",
        );
      }
    }
    if (rateLimit.window !== undefined) {
      result.rateLimitWindow = positiveInteger(
        rateLimit.window,
        "options.rateLimit.window",
      );
    }
    if (rateLimit.max !== undefined) {
      result.rateLimitMax = positiveInteger(
        rateLimit.max,
        "options.rateLimit.max",
      );
    }
    if (rateLimit.customRules !== undefined) {
      const rules = requireRecord(
        rateLimit.customRules,
        "options.rateLimit.customRules",
      );
      for (const [pattern, rule] of Object.entries(rules)) {
        if (pattern.length === 0) {
          throw new Error("options.rateLimit.customRules keys must be non-empty");
        }
        if (rule === false) {
          result.rateLimitRules.push({
            pattern,
            enabled: false,
            windowSeconds: 0,
            maxRequests: 0,
          });
          continue;
        }
        const ruleRecord = requireRecord(
          rule,
          `options.rateLimit.customRules[${pattern}]`,
        );
        rejectUnknownKeys(
          ruleRecord,
          ["window", "max"],
          `options.rateLimit.customRules[${pattern}]`,
        );
        result.rateLimitRules.push({
          pattern,
          enabled: true,
          windowSeconds: positiveInteger(
            ruleRecord.window,
            `options.rateLimit.customRules[${pattern}].window`,
          ),
          maxRequests: positiveInteger(
            ruleRecord.max,
            `options.rateLimit.customRules[${pattern}].max`,
          ),
        });
      }
    }
  }

  if (options.advanced !== undefined) {
    const advanced = requireRecord(options.advanced, "options.advanced");
    rejectUnknownKeys(
      advanced,
      [
        "ipAddress",
        "disableOriginCheck",
        "disableCSRFCheck",
        "database",
        "cookiePrefix",
        "cookies",
        "useSecureCookies",
        "defaultCookieAttributes",
        "crossSubDomainCookies",
        "trustedProxyHeaders",
        "skipTrailingSlashes",
      ],
      "options.advanced",
    );
    if (advanced.skipTrailingSlashes !== undefined) {
      if (typeof advanced.skipTrailingSlashes !== "boolean") {
        throw new Error(
          "options.advanced.skipTrailingSlashes must be a boolean",
        );
      }
      result.skipTrailingSlashes = advanced.skipTrailingSlashes;
    }
    if (advanced.crossSubDomainCookies !== undefined) {
      const cross = requireRecord(
        advanced.crossSubDomainCookies,
        "options.advanced.crossSubDomainCookies",
      );
      if (cross.additionalCookies !== undefined) {
        const additional = stringArray(
          cross.additionalCookies,
          "options.advanced.crossSubDomainCookies.additionalCookies",
        );
        for (const name of additional) {
          if (/[;\s\u0000-\u001f\u007f]/.test(name)) {
            throw new Error(
              `options.advanced.crossSubDomainCookies.additionalCookies entry is invalid: ${name}`,
            );
          }
        }
        result.crossSubDomainAdditionalCookies = additional;
      }
    }
    if (advanced.database !== undefined) {
      const database = requireRecord(advanced.database, "options.advanced.database");
      rejectUnknownKeys(
        database,
        ["generateId", "defaultFindManyLimit", "joins"],
        "options.advanced.database",
      );
      if (database.defaultFindManyLimit !== undefined) {
        result.defaultFindManyLimit = positiveInteger(
          database.defaultFindManyLimit,
          "options.advanced.database.defaultFindManyLimit",
        );
      }
      if (database.joins !== undefined) {
        if (typeof database.joins !== "boolean") {
          throw new Error(
            "options.advanced.database.joins must be a boolean",
          );
        }
        result.databaseJoins = database.joins;
      }
    }
    if (advanced.disableOriginCheck !== undefined) {
      if (typeof advanced.disableOriginCheck !== "boolean") {
        throw new Error("options.advanced.disableOriginCheck must be a boolean");
      }
      result.disableOriginCheck = advanced.disableOriginCheck;
    }
    if (advanced.disableCSRFCheck !== undefined) {
      if (typeof advanced.disableCSRFCheck !== "boolean") {
        throw new Error("options.advanced.disableCSRFCheck must be a boolean");
      }
      result.disableCsrfCheck = advanced.disableCSRFCheck;
      result.disableCsrfCheckExplicit = true;
    }
    if (advanced.trustedProxyHeaders !== undefined) {
      if (typeof advanced.trustedProxyHeaders !== "boolean") {
        throw new Error("options.advanced.trustedProxyHeaders must be a boolean");
      }
      result.trustedProxyHeaders = advanced.trustedProxyHeaders;
    }
    if (advanced.ipAddress !== undefined) {
      const ipAddress = requireRecord(
        advanced.ipAddress,
        "options.advanced.ipAddress",
      );
      rejectUnknownKeys(
        ipAddress,
        [
          "trustedProxies",
          "ipv6Subnet",
          "ipAddressHeaders",
          "disableIpTracking",
        ],
        "options.advanced.ipAddress",
      );
      if (ipAddress.trustedProxies !== undefined) {
        result.trustedProxies = stringArray(
          ipAddress.trustedProxies,
          "options.advanced.ipAddress.trustedProxies",
        );
      }
      if (ipAddress.ipAddressHeaders !== undefined) {
        result.ipAddressHeaders = stringArray(
          ipAddress.ipAddressHeaders,
          "options.advanced.ipAddress.ipAddressHeaders",
        );
      }
      if (ipAddress.ipv6Subnet !== undefined) {
        if (
          typeof ipAddress.ipv6Subnet !== "number" ||
          !Number.isInteger(ipAddress.ipv6Subnet) ||
          ipAddress.ipv6Subnet < 0 ||
          ipAddress.ipv6Subnet > 128
        ) {
          throw new Error(
            "options.advanced.ipAddress.ipv6Subnet must be an integer from 0 to 128",
          );
        }
        result.ipv6Subnet = ipAddress.ipv6Subnet;
      }
      if (ipAddress.disableIpTracking !== undefined) {
        if (typeof ipAddress.disableIpTracking !== "boolean") {
          throw new Error(
            "options.advanced.ipAddress.disableIpTracking must be a boolean",
          );
        }
        result.disableIpTracking = ipAddress.disableIpTracking;
      }
    }
  }

  return result;
}

type HostEmailPasswordOptions = {
  enabled: boolean;
  autoSignIn: boolean;
  minPasswordLength: number;
  maxPasswordLength: number;
  disableSignUp: boolean;
  requireEmailVerification: boolean;
  sendResetPassword: boolean;
  resetPasswordTemplate: string;
  resetPasswordEffects: string[];
  resetPasswordTokenExpiresIn: number;
  revokeSessionsOnPasswordReset: boolean;
  onPasswordResetEffects: string[];
};

function hostEmailPasswordOptions(
  profile: Profile,
  resetFixtures: readonly ProfileDeliveryFixture[],
  hookFixtures: readonly ProfileHookFixture[],
): HostEmailPasswordOptions {
  const result: HostEmailPasswordOptions = {
    enabled: true,
    autoSignIn: true,
    minPasswordLength: 8,
    maxPasswordLength: 128,
    disableSignUp: false,
    requireEmailVerification: false,
    sendResetPassword: false,
    resetPasswordTemplate: "",
    resetPasswordEffects: [],
    resetPasswordTokenExpiresIn: 3600,
    revokeSessionsOnPasswordReset: false,
    onPasswordResetEffects: [],
  };
  const raw = profile.options.emailAndPassword;
  if (raw !== undefined) {
    const options = requireRecord(raw, "options.emailAndPassword");
    for (const key of [
      "sendResetPassword",
      "onPasswordReset",
      "password",
      "onExistingUserSignUp",
      "customSyntheticUser",
    ]) {
      if (options[key] !== undefined) {
        throw new Error(
          `Blood host does not support options.emailAndPassword.${key} callback; use effects fixtures and host services`,
        );
      }
    }
    rejectUnknownKeys(
      options,
      [
        "enabled",
        "autoSignIn",
        "minPasswordLength",
        "maxPasswordLength",
        "disableSignUp",
        "requireEmailVerification",
        "resetPasswordTokenExpiresIn",
        "revokeSessionsOnPasswordReset",
      ],
      "options.emailAndPassword",
    );
    if (options.enabled !== undefined) {
      if (typeof options.enabled !== "boolean") {
        throw new Error("options.emailAndPassword.enabled must be a boolean");
      }
      result.enabled = options.enabled;
    }
    if (options.autoSignIn !== undefined) {
      if (typeof options.autoSignIn !== "boolean") {
        throw new Error("options.emailAndPassword.autoSignIn must be a boolean");
      }
      result.autoSignIn = options.autoSignIn;
    }
    if (options.minPasswordLength !== undefined) {
      result.minPasswordLength = positiveInteger(
        options.minPasswordLength,
        "options.emailAndPassword.minPasswordLength",
      );
    }
    if (options.maxPasswordLength !== undefined) {
      result.maxPasswordLength = positiveInteger(
        options.maxPasswordLength,
        "options.emailAndPassword.maxPasswordLength",
      );
    }
    if (options.disableSignUp !== undefined) {
      if (typeof options.disableSignUp !== "boolean") {
        throw new Error(
          "options.emailAndPassword.disableSignUp must be a boolean",
        );
      }
      result.disableSignUp = options.disableSignUp;
    }
    if (options.requireEmailVerification !== undefined) {
      if (typeof options.requireEmailVerification !== "boolean") {
        throw new Error(
          "options.emailAndPassword.requireEmailVerification must be a boolean",
        );
      }
      result.requireEmailVerification = options.requireEmailVerification;
    }
    if (options.revokeSessionsOnPasswordReset !== undefined) {
      if (typeof options.revokeSessionsOnPasswordReset !== "boolean") {
        throw new Error(
          "options.emailAndPassword.revokeSessionsOnPasswordReset must be a boolean",
        );
      }
      result.revokeSessionsOnPasswordReset =
        options.revokeSessionsOnPasswordReset;
    }
    if (options.resetPasswordTokenExpiresIn !== undefined) {
      if (
        typeof options.resetPasswordTokenExpiresIn !== "number" ||
        !Number.isInteger(options.resetPasswordTokenExpiresIn) ||
        options.resetPasswordTokenExpiresIn < 0 ||
        options.resetPasswordTokenExpiresIn > 315_576_000
      ) {
        throw new Error(
          "options.emailAndPassword.resetPasswordTokenExpiresIn must be a non-negative integer",
        );
      }
      result.resetPasswordTokenExpiresIn =
        options.resetPasswordTokenExpiresIn;
    }
  }
  const sendResetPassword = resetFixtures.length > 0;
  let resetTemplate = "";
  if (sendResetPassword) {
    const first = resetFixtures[0] as { template?: string };
    resetTemplate = first.template ?? "email.reset_password";
    for (const fixture of resetFixtures) {
      const current =
        (fixture as { template?: string }).template ?? "email.reset_password";
      if (current !== resetTemplate) {
        throw new Error(
          "Blood host requires all resetPassword fixtures to share one delivery template",
        );
      }
    }
  }
  result.sendResetPassword = sendResetPassword;
  result.resetPasswordTemplate = resetTemplate;
  result.resetPasswordEffects = resetFixtures.map((fixture) => fixture.name);
  result.onPasswordResetEffects = hookFixtures
    .filter((hook) => hook.hook === "onPasswordReset")
    .map((hook) => hook.name);
  return result;
}

type HostSessionOptions = {
  expiresIn: number;
  updateAge: number;
  freshAge: number;
  deferSessionRefresh: boolean;
  disableSessionRefresh: boolean;
  storeSessionInDatabase: boolean;
  preserveSessionInDatabase: boolean;
  cookieCacheEnabled: boolean;
  cookieCacheStrategy: "compact" | "jwt" | "jwe";
  cookieCacheMaxAge: number;
  cookieCacheVersion: string;
  cookieCacheRefresh: "disabled" | "enabled" | "custom";
  cookieCacheRefreshUpdateAge: number | null;
};

function hostSessionOptions(profile: Profile): HostSessionOptions {
  const result: HostSessionOptions = {
    expiresIn: 604800,
    updateAge: 86400,
    freshAge: 86400,
    deferSessionRefresh: false,
    disableSessionRefresh: false,
    storeSessionInDatabase: false,
    preserveSessionInDatabase: false,
    cookieCacheEnabled: false,
    cookieCacheStrategy: "compact",
    cookieCacheMaxAge: 300,
    cookieCacheVersion: "1",
    cookieCacheRefresh: "disabled",
    cookieCacheRefreshUpdateAge: null,
  };
  const raw = profile.options.session;
  if (raw === undefined) return result;
  const options = requireRecord(raw, "options.session");
  rejectUnknownKeys(
    options,
    [
      "expiresIn",
      "updateAge",
      "freshAge",
      "deferSessionRefresh",
      "disableSessionRefresh",
      "storeSessionInDatabase",
      "preserveSessionInDatabase",
      "cookieCache",
      "modelName",
      "fields",
      "additionalFields",
    ],
    "options.session",
  );
  if (options.expiresIn !== undefined) {
    result.expiresIn = positiveInteger(
      options.expiresIn,
      "options.session.expiresIn",
    );
  }
  if (options.updateAge !== undefined) {
    result.updateAge = nonNegativeInteger(
      options.updateAge,
      "options.session.updateAge",
    );
  }
  if (options.freshAge !== undefined) {
    result.freshAge = nonNegativeInteger(
      options.freshAge,
      "options.session.freshAge",
    );
  }
  if (options.deferSessionRefresh !== undefined) {
    if (typeof options.deferSessionRefresh !== "boolean") {
      throw new Error("options.session.deferSessionRefresh must be a boolean");
    }
    result.deferSessionRefresh = options.deferSessionRefresh;
  }
  if (options.disableSessionRefresh !== undefined) {
    if (typeof options.disableSessionRefresh !== "boolean") {
      throw new Error("options.session.disableSessionRefresh must be a boolean");
    }
    result.disableSessionRefresh = options.disableSessionRefresh;
  }
  if (options.storeSessionInDatabase !== undefined) {
    if (typeof options.storeSessionInDatabase !== "boolean") {
      throw new Error(
        "options.session.storeSessionInDatabase must be a boolean",
      );
    }
    result.storeSessionInDatabase = options.storeSessionInDatabase;
  }
  if (options.preserveSessionInDatabase !== undefined) {
    if (typeof options.preserveSessionInDatabase !== "boolean") {
      throw new Error(
        "options.session.preserveSessionInDatabase must be a boolean",
      );
    }
    result.preserveSessionInDatabase = options.preserveSessionInDatabase;
  }
  if (options.cookieCache !== undefined) {
    const cookieCache = requireRecord(
      options.cookieCache,
      "options.session.cookieCache",
    );
    rejectUnknownKeys(
      cookieCache,
      ["enabled", "strategy", "maxAge", "version", "refreshCache"],
      "options.session.cookieCache",
    );
    if (cookieCache.enabled !== undefined) {
      if (typeof cookieCache.enabled !== "boolean") {
        throw new Error("options.session.cookieCache.enabled must be a boolean");
      }
      result.cookieCacheEnabled = cookieCache.enabled;
    }
    if (cookieCache.strategy !== undefined) {
      if (
        cookieCache.strategy !== "compact" &&
        cookieCache.strategy !== "jwt" &&
        cookieCache.strategy !== "jwe"
      ) {
        throw new Error(
          "options.session.cookieCache.strategy must be compact, jwt, or jwe",
        );
      }
      result.cookieCacheStrategy = cookieCache.strategy;
    }
    if (cookieCache.maxAge !== undefined) {
      const maxAge = positiveInteger(
        cookieCache.maxAge,
        "options.session.cookieCache.maxAge",
      );
      if (maxAge > 34560000) {
        throw new Error(
          "options.session.cookieCache.maxAge must be at most 34560000",
        );
      }
      result.cookieCacheMaxAge = maxAge;
    }
    if (cookieCache.version !== undefined) {
      if (typeof cookieCache.version !== "string") {
        throw new Error(
          "options.session.cookieCache.version must be a string; function callbacks are not supported",
        );
      }
      if (
        cookieCache.version.length > 256 ||
        /[\u0000-\u001f\u007f]/.test(cookieCache.version)
      ) {
        throw new Error("options.session.cookieCache.version is invalid");
      }
      result.cookieCacheVersion =
        cookieCache.version.length === 0 ? "1" : cookieCache.version;
    }
    if (cookieCache.refreshCache !== undefined) {
      if (typeof cookieCache.refreshCache === "boolean") {
        result.cookieCacheRefresh = cookieCache.refreshCache
          ? "enabled"
          : "disabled";
      } else {
        const refresh = requireRecord(
          cookieCache.refreshCache,
          "options.session.cookieCache.refreshCache",
        );
        rejectUnknownKeys(
          refresh,
          ["updateAge"],
          "options.session.cookieCache.refreshCache",
        );
        if (refresh.updateAge !== undefined) {
          const updateAge = nonNegativeInteger(
            refresh.updateAge,
            "options.session.cookieCache.refreshCache.updateAge",
          );
          if (updateAge > 34560000) {
            throw new Error(
              "options.session.cookieCache.refreshCache.updateAge must be at most 34560000",
            );
          }
          result.cookieCacheRefresh = "custom";
          result.cookieCacheRefreshUpdateAge = updateAge;
        } else {
          result.cookieCacheRefresh = "custom";
          result.cookieCacheRefreshUpdateAge = Math.floor(
            result.cookieCacheMaxAge * 0.2,
          );
        }
      }
    }
  }
  return result;
}

const CORE_MODEL_FIELDS: Record<string, readonly string[]> = {
  user: [
    "name",
    "email",
    "emailVerified",
    "image",
    "createdAt",
    "updatedAt",
  ],
  session: [
    "expiresAt",
    "token",
    "createdAt",
    "updatedAt",
    "ipAddress",
    "userAgent",
    "userId",
  ],
  account: [
    "accountId",
    "providerId",
    "userId",
    "accessToken",
    "refreshToken",
    "idToken",
    "accessTokenExpiresAt",
    "refreshTokenExpiresAt",
    "scope",
    "password",
    "createdAt",
    "updatedAt",
  ],
  verification: [
    "identifier",
    "value",
    "expiresAt",
    "createdAt",
    "updatedAt",
  ],
  rateLimit: ["key", "count", "lastRequest"],
  jwks: [
    "publicKey",
    "privateKey",
    "createdAt",
    "expiresAt",
    "alg",
    "crv",
  ],
  passkey: [
    "name",
    "publicKey",
    "userId",
    "credentialID",
    "counter",
    "deviceType",
    "backedUp",
    "transports",
    "createdAt",
    "aaguid",
  ],
  walletAddress: ["userId", "address", "chainId", "isPrimary", "createdAt"],
  ssoProvider: [
    "issuer",
    "oidcConfig",
    "samlConfig",
    "userId",
    "providerId",
    "organizationId",
    "domain",
    "domainVerified",
  ],
  scimConnectionBinding: [
    "connectionId",
    "connectionKey",
    "provisioningDomainId",
    "createdAt",
    "decommissionedAt",
    "decommissionStatus",
    "decommissionCursorUserId",
    "decommissionReconciledUserCount",
    "decommissionBatchCount",
    "decommissionRevision",
    "decommissionCompletedAt",
    "decommissionLeaseId",
    "decommissionLeaseExpiresAt",
  ],
  scimIdentityTombstone: [
    "connectionId",
    "provisioningDomainId",
    "externalId",
    "externalIdKey",
    "userId",
    "profile",
    "deletedAt",
  ],
  scimSubject: [
    "userId",
    "profileSourceId",
    "revision",
    "createdAt",
    "updatedAt",
  ],
  scimUser: [
    "connectionId",
    "provisioningDomainId",
    "userId",
    "connectionUserKey",
    "userName",
    "userNameKey",
    "primaryEmail",
    "workEmailValueIndex",
    "emailValueIndex",
    "displayName",
    "formattedName",
    "givenName",
    "familyName",
    "serializedEmails",
    "serializedAttributes",
    "externalId",
    "externalIdKey",
    "active",
    "orderKey",
    "createdAt",
    "updatedAt",
  ],
  scimProjectionGrant: [
    "connectionId",
    "provisioningDomainId",
    "scimUserId",
    "userId",
    "sourceKind",
    "sourceId",
    "sourceValue",
    "role",
    "grantKey",
    "createdAt",
    "updatedAt",
  ],
  scimGroup: [
    "connectionId",
    "provisioningDomainId",
    "revision",
    "displayName",
    "displayNameKey",
    "externalId",
    "externalIdKey",
    "orderKey",
    "createdAt",
    "updatedAt",
  ],
  scimGroupMember: [
    "connectionId",
    "groupId",
    "scimUserId",
    "membershipKey",
    "createdAt",
  ],
  scimManagedConnection: [
    "creationRequestId",
    "connectionId",
    "provisioningDomainId",
    "status",
    "revision",
    "createdAt",
    "createdBy",
    "decommissionStartedAt",
    "decommissionStartedBy",
    "decommissionedAt",
    "decommissionedBy",
  ],
  scimManagedCredential: [
    "connectionRecordId",
    "credentialId",
    "tokenDigest",
    "hashVersion",
    "activeSlotKey",
    "status",
    "serializedScopes",
    "expiresAt",
    "createdAt",
    "createdBy",
    "lastUsedAt",
    "revokedAt",
    "revokedBy",
    "decommissionedAt",
  ],
  scimManagedConnectionEvent: [
    "connectionRecordId",
    "eventKey",
    "sequence",
    "type",
    "actorId",
    "credentialId",
    "createdAt",
  ],
  deviceCode: [
    "deviceCode",
    "userCode",
    "userId",
    "expiresAt",
    "status",
    "lastPolledAt",
    "pollingInterval",
    "clientId",
    "scope",
    "oauthClientId",
    "resources",
  ],
  oauthClient: [
    "clientId",
    "clientSecret",
    "clientDiscoveryId",
    "disabled",
    "skipConsent",
    "enableEndSession",
    "subjectType",
    "scopes",
    "clientCredentialsScopes",
    "userId",
    "createdAt",
    "updatedAt",
    "name",
    "uri",
    "icon",
    "contacts",
    "tos",
    "policy",
    "softwareId",
    "softwareVersion",
    "softwareStatement",
    "redirectUris",
    "postLogoutRedirectUris",
    "backchannelLogoutUri",
    "backchannelLogoutSessionRequired",
    "tokenEndpointAuthMethod",
    "applicationType",
    "jwks",
    "jwksUri",
    "grantTypes",
    "responseTypes",
    "requirePKCE",
    "dpopBoundAccessTokens",
    "referenceId",
    "metadata",
  ],
  oauthConsent: [
    "clientId",
    "userId",
    "referenceId",
    "resources",
    "requestedUserInfoClaims",
    "scopes",
    "createdAt",
    "updatedAt",
  ],
  oauthClientAssertion: ["expiresAt"],
  oauthRefreshToken: [
    "token",
    "clientId",
    "sessionId",
    "userId",
    "referenceId",
    "authorizationCodeId",
    "resources",
    "requestedUserInfoClaims",
    "expiresAt",
    "createdAt",
    "revoked",
    "rotatedAt",
    "rotationReplayResponse",
    "rotationReplayExpiresAt",
    "authTime",
    "confirmation",
    "scopes",
  ],
  oauthAccessToken: [
    "token",
    "clientId",
    "sessionId",
    "userId",
    "referenceId",
    "authorizationCodeId",
    "resources",
    "requestedUserInfoClaims",
    "refreshId",
    "expiresAt",
    "createdAt",
    "revoked",
    "confirmation",
    "scopes",
  ],
  oauthResource: [
    "identifier",
    "name",
    "accessTokenTtl",
    "refreshTokenTtl",
    "signingAlgorithm",
    "signingKeyId",
    "allowedScopes",
    "customClaims",
    "dpopBoundAccessTokensRequired",
    "disabled",
    "createdAt",
    "updatedAt",
    "policyVersion",
    "metadata",
  ],
  oauthClientResource: [
    "clientId",
    "resourceId",
    "metadata",
    "createdAt",
  ],
  apikey: [
    "configId",
    "name",
    "start",
    "referenceId",
    "prefix",
    "key",
    "refillInterval",
    "refillAmount",
    "lastRefillAt",
    "enabled",
    "rateLimitEnabled",
    "rateLimitTimeWindow",
    "rateLimitMax",
    "requestCount",
    "remaining",
    "lastRequest",
    "expiresAt",
    "createdAt",
    "updatedAt",
    "permissions",
    "metadata",
  ],
  twoFactor: [
    "secret",
    "backupCodes",
    "userId",
    "verified",
    "failedVerificationCount",
    "lockedUntil",
  ],
  organization: ["name", "slug", "logo", "createdAt", "metadata"],
  member: ["organizationId", "userId", "role", "createdAt"],
  invitation: [
    "organizationId",
    "email",
    "role",
    "status",
    "expiresAt",
    "createdAt",
    "inviterId",
    "teamId",
  ],
  team: ["name", "memberCount", "organizationId", "createdAt", "updatedAt"],
  teamMember: ["teamId", "userId", "membershipKey", "createdAt"],
  organizationRole: [
    "organizationId",
    "role",
    "permission",
    "createdAt",
    "updatedAt",
  ],
};

type HostFieldMapping = { canonical: string; column: string };
type HostAdditionalField = {
  name: string;
  column: string;
  type: string;
  required: boolean;
  input: boolean;
  returned: boolean;
  unique: boolean;
  index: boolean;
  bigint: boolean;
  defaultJson?: string;
  validatorKind?: string;
  transformKind?: string;
  transformPrefix?: string;
};
type HostModelMapping = {
  model: string;
  table: string;
  fields: HostFieldMapping[];
  additionalFields: HostAdditionalField[];
};

function parseHostFieldMappings(
  value: unknown,
  model: string,
  label: string,
): HostFieldMapping[] {
  const record = requireRecord(value, label);
  const allowed = CORE_MODEL_FIELDS[model] ?? [];
  const out: HostFieldMapping[] = [];
  for (const [canonical, column] of Object.entries(record)) {
    if (!allowed.includes(canonical)) {
      throw new Error(`Blood host does not support ${label}.${canonical}`);
    }
    if (typeof column !== "string" || column.length === 0) {
      throw new Error(`${label}.${canonical} must be a non-empty string`);
    }
    out.push({ canonical, column });
  }
  return out;
}

function parseHostAdditionalFields(
  value: unknown,
  label: string,
): HostAdditionalField[] {
  const record = requireRecord(value, label);
  const out: HostAdditionalField[] = [];
  for (const [name, rawSpec] of Object.entries(record)) {
    if (name.length === 0) {
      throw new Error(`${label} field names must be non-empty`);
    }
    const spec = requireRecord(rawSpec, `${label}.${name}`);
    rejectUnknownKeys(
      spec,
      [
        "type",
        "required",
        "defaultValue",
        "input",
        "returned",
        "fieldName",
        "index",
        "unique",
        "bigint",
        "validator",
        "transform",
      ],
      `${label}.${name}`,
    );
    const type = spec.type;
    if (
      type !== "string" &&
      type !== "number" &&
      type !== "boolean" &&
      type !== "date" &&
      type !== "json" &&
      type !== "string[]" &&
      type !== "number[]"
    ) {
      throw new Error(`${label}.${name}.type is not supported`);
    }
    const boolValue = (key: string, fallback: boolean): boolean => {
      const entry = spec[key];
      if (entry === undefined) return fallback;
      if (typeof entry !== "boolean") {
        throw new Error(`${label}.${name}.${key} must be a boolean`);
      }
      return entry;
    };
    const fieldName = spec.fieldName;
    if (
      fieldName !== undefined &&
      (typeof fieldName !== "string" || fieldName.length === 0)
    ) {
      throw new Error(`${label}.${name}.fieldName must be a non-empty string`);
    }
    const bigint = boolValue("bigint", false);
    if (bigint && type !== "number") {
      throw new Error(`${label}.${name}.bigint requires type number`);
    }
    const field: HostAdditionalField = {
      name,
      column: (fieldName as string | undefined) ?? name,
      type,
      required: boolValue("required", true),
      input: boolValue("input", true),
      returned: boolValue("returned", true),
      unique: boolValue("unique", false),
      index: boolValue("index", false),
      bigint,
    };
    if (spec.validator !== undefined) {
      const validator = requireRecord(spec.validator, `${label}.${name}.validator`);
      rejectUnknownKeys(validator, ["kind"], `${label}.${name}.validator`);
      if (validator.kind !== "email") {
        throw new Error(`${label}.${name}.validator.kind is not supported`);
      }
      field.validatorKind = "email";
    }
    if (spec.transform !== undefined) {
      const transform = requireRecord(spec.transform, `${label}.${name}.transform`);
      if (transform.kind === "lowercase" || transform.kind === "uppercase" || transform.kind === "trim") {
        rejectUnknownKeys(transform, ["kind"], `${label}.${name}.transform`);
        field.transformKind = transform.kind;
      } else if (transform.kind === "prefix") {
        rejectUnknownKeys(transform, ["kind", "prefix"], `${label}.${name}.transform`);
        if (typeof transform.prefix !== "string" || transform.prefix.length === 0) {
          throw new Error(`${label}.${name}.transform.prefix must be a non-empty string`);
        }
        field.transformKind = "prefix";
        field.transformPrefix = transform.prefix;
      } else {
        throw new Error(`${label}.${name}.transform.kind is not supported`);
      }
    }
    if (Object.prototype.hasOwnProperty.call(spec, "defaultValue")) {
      const defaultValue = spec.defaultValue;
      const serialized = JSON.stringify(defaultValue);
      if (serialized === undefined) {
        throw new Error(`${label}.${name}.defaultValue is not serializable`);
      }
      field.defaultJson = serialized;
    }
    out.push(field);
  }
  return out;
}

function parseHostModelMapping(
  model: string,
  raw: unknown,
  allowAdditional: boolean,
): HostModelMapping | null {
  const record = requireRecord(raw, `options.${model}`);
  const allowedKeys = ["modelName", "fields", "additionalFields"];
  const present = allowedKeys.filter((key) =>
    Object.prototype.hasOwnProperty.call(record, key),
  );
  if (present.length === 0) return null;
  if (!allowAdditional && record.additionalFields !== undefined) {
    throw new Error(`Blood host does not support options.${model}.additionalFields`);
  }
  const modelName = record.modelName;
  if (
    modelName !== undefined &&
    (typeof modelName !== "string" || modelName.length === 0)
  ) {
    throw new Error(`options.${model}.modelName must be a non-empty string`);
  }
  const table =
    (modelName as string | undefined) ??
    (model === "rateLimit" ? "rateLimit" : model);
  const fields =
    record.fields === undefined
      ? []
      : parseHostFieldMappings(record.fields, model, `options.${model}.fields`);
  const additionalFields =
    record.additionalFields === undefined
      ? []
      : parseHostAdditionalFields(
          record.additionalFields,
          `options.${model}.additionalFields`,
        );
  return { model, table, fields, additionalFields };
}

function hostModelMappings(profile: Profile): HostModelMapping[] {
  const options = profile.options as Record<string, unknown>;
  const mappings: HostModelMapping[] = [];
  for (const model of ["user", "session", "account", "verification"]) {
    const raw = options[model];
    if (raw === undefined) continue;
    const record = requireRecord(raw, `options.${model}`);
    if (model === "verification") {
      rejectUnknownKeys(
        record,
        [
          "modelName",
          "fields",
          "additionalFields",
          "storeIdentifier",
          "disableCleanup",
          "storeInDatabase",
        ],
        `options.${model}`,
      );
    } else if (model === "account") {
      rejectUnknownKeys(
        record,
        [
          "modelName",
          "fields",
          "additionalFields",
          "storeAccountCookie",
          "storeStateStrategy",
          "skipStateCookieCheck",
          "updateAccountOnSignIn",
          "encryptOAuthTokens",
          "accountLinking",
        ],
        `options.${model}`,
      );
    } else if (model === "user") {
      rejectUnknownKeys(
        record,
        [
          "modelName",
          "fields",
          "additionalFields",
          "changeEmail",
          "deleteUser",
          "validateUserInfo",
        ],
        `options.${model}`,
      );
    } else if (model !== "session") {
      rejectUnknownKeys(
        record,
        ["modelName", "fields", "additionalFields"],
        `options.${model}`,
      );
    }
    const mapping = parseHostModelMapping(model, raw, true);
    if (mapping) mappings.push(mapping);
  }
  if (options.rateLimit !== undefined) {
    const mapping = parseHostModelMapping("rateLimit", options.rateLimit, false);
    if (mapping) mappings.push(mapping);
  }
  const twoFactorSchema = profile.twoFactor?.schema;
  const userFlagColumn = twoFactorSchema?.user?.fields?.twoFactorEnabled;
  if (userFlagColumn !== undefined) {
    let userMapping = mappings.find((mapping) => mapping.model === "user");
    if (!userMapping) {
      userMapping = {
        model: "user",
        table: "user",
        fields: [],
        additionalFields: [],
      };
      mappings.push(userMapping);
    }
    if (
      !userMapping.additionalFields.some(
        (field) => field.name === "twoFactorEnabled",
      )
    ) {
      userMapping.additionalFields.push({
        name: "twoFactorEnabled",
        column: userFlagColumn,
        type: "boolean",
        required: false,
        input: false,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
        defaultJson: "false",
      });
    }
  }
  if (twoFactorSchema?.twoFactor?.fields !== undefined) {
    const fields = parseHostFieldMappings(
      twoFactorSchema.twoFactor.fields,
      "twoFactor",
      "twoFactor.schema.twoFactor.fields",
    );
    if (fields.length > 0) {
      mappings.push({
        model: "twoFactor",
        table: profile.twoFactor?.twoFactorTable ?? "twoFactor",
        fields,
        additionalFields: [],
      });
    }
  }
  const adminSchema = profile.admin?.schema;
  const adminUserColumns = adminSchema?.user?.fields ?? {};
  const adminUserFields = Object.entries(adminUserColumns);
  if (adminUserFields.length > 0) {
    let userMapping = mappings.find((mapping) => mapping.model === "user");
    if (!userMapping) {
      userMapping = {
        model: "user",
        table: "user",
        fields: [],
        additionalFields: [],
      };
      mappings.push(userMapping);
    }
    for (const [name, column] of adminUserFields) {
      if (userMapping.additionalFields.some((field) => field.name === name)) {
        continue;
      }
      const type = name === "banned" ? "boolean" : name === "banExpires" ? "date" : "string";
      userMapping.additionalFields.push({
        name,
        column,
        type,
        required: false,
        input: false,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
        ...(name === "banned" ? { defaultJson: "false" } : {}),
      });
    }
  }
  const anonymousSchema = profile.anonymous?.schema;
  const anonymousColumn = anonymousSchema?.user?.fields?.isAnonymous;
  if (anonymousColumn !== undefined) {
    let userMapping = mappings.find((mapping) => mapping.model === "user");
    if (!userMapping) {
      userMapping = {
        model: "user",
        table: "user",
        fields: [],
        additionalFields: [],
      };
      mappings.push(userMapping);
    }
    if (
      !userMapping.additionalFields.some(
        (field) => field.name === "isAnonymous",
      )
    ) {
      userMapping.additionalFields.push({
        name: "isAnonymous",
        column: anonymousColumn,
        type: "boolean",
        required: false,
        input: false,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
        defaultJson: "false",
      });
    }
  }
  const usernameSchema = profile.username?.schema;
  const usernameColumns = usernameSchema?.user?.fields ?? {};
  const usernameColumn = usernameColumns.username;
  if (usernameColumn !== undefined) {
    let userMapping = mappings.find((mapping) => mapping.model === "user");
    if (!userMapping) {
      userMapping = {
        model: "user",
        table: "user",
        fields: [],
        additionalFields: [],
      };
      mappings.push(userMapping);
    }
    if (
      !userMapping.additionalFields.some((field) => field.name === "username")
    ) {
      userMapping.additionalFields.push({
        name: "username",
        column: usernameColumn,
        type: "string",
        required: false,
        input: true,
        returned: true,
        unique: true,
        index: false,
        bigint: false,
      });
    }
  }
  const displayUsernameColumn = usernameColumns.displayUsername;
  if (displayUsernameColumn !== undefined) {
    let userMapping = mappings.find((mapping) => mapping.model === "user");
    if (!userMapping) {
      userMapping = {
        model: "user",
        table: "user",
        fields: [],
        additionalFields: [],
      };
      mappings.push(userMapping);
    }
    if (
      !userMapping.additionalFields.some(
        (field) => field.name === "displayUsername",
      )
    ) {
      userMapping.additionalFields.push({
        name: "displayUsername",
        column: displayUsernameColumn,
        type: "string",
        required: false,
        input: true,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
      });
    }
  }
  const phoneSchema = profile.phoneNumber?.schema;
  const phoneColumns = phoneSchema?.user?.fields ?? {};
  if (phoneColumns.phoneNumber !== undefined || phoneColumns.phoneNumberVerified !== undefined) {
    let userMapping = mappings.find((mapping) => mapping.model === "user");
    if (!userMapping) {
      userMapping = {
        model: "user",
        table: "user",
        fields: [],
        additionalFields: [],
      };
      mappings.push(userMapping);
    }
    if (
      phoneColumns.phoneNumber !== undefined &&
      !userMapping.additionalFields.some((field) => field.name === "phoneNumber")
    ) {
      userMapping.additionalFields.push({
        name: "phoneNumber",
        column: phoneColumns.phoneNumber,
        type: "string",
        required: false,
        input: true,
        returned: true,
        unique: true,
        index: false,
        bigint: false,
      });
    }
    if (
      phoneColumns.phoneNumberVerified !== undefined &&
      !userMapping.additionalFields.some(
        (field) => field.name === "phoneNumberVerified",
      )
    ) {
      userMapping.additionalFields.push({
        name: "phoneNumberVerified",
        column: phoneColumns.phoneNumberVerified,
        type: "boolean",
        required: false,
        input: false,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
      });
    }
  }
  const impersonatedColumn = adminSchema?.session?.fields?.impersonatedBy;
  if (impersonatedColumn !== undefined) {
    let sessionMapping = mappings.find((mapping) => mapping.model === "session");
    if (!sessionMapping) {
      sessionMapping = {
        model: "session",
        table: "session",
        fields: [],
        additionalFields: [],
      };
      mappings.push(sessionMapping);
    }
    if (
      !sessionMapping.additionalFields.some(
        (field) => field.name === "impersonatedBy",
      )
    ) {
      sessionMapping.additionalFields.push({
        name: "impersonatedBy",
        column: impersonatedColumn,
        type: "string",
        required: false,
        input: false,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
      });
    }
  }
  const organizationSchema = profile.organization?.schema;
  const activeOrgColumn =
    organizationSchema?.session?.fields?.activeOrganizationId;
  const activeTeamColumn =
    organizationSchema?.session?.fields?.activeTeamId;
  if (activeOrgColumn !== undefined || activeTeamColumn !== undefined) {
    let sessionMapping = mappings.find((mapping) => mapping.model === "session");
    if (!sessionMapping) {
      sessionMapping = {
        model: "session",
        table: "session",
        fields: [],
        additionalFields: [],
      };
      mappings.push(sessionMapping);
    }
    if (
      activeOrgColumn !== undefined &&
      !sessionMapping.additionalFields.some(
        (field) => field.name === "activeOrganizationId",
      )
    ) {
      sessionMapping.additionalFields.push({
        name: "activeOrganizationId",
        column: activeOrgColumn,
        type: "string",
        required: false,
        input: false,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
      });
    }
    if (
      activeTeamColumn !== undefined &&
      !sessionMapping.additionalFields.some(
        (field) => field.name === "activeTeamId",
      )
    ) {
      sessionMapping.additionalFields.push({
        name: "activeTeamId",
        column: activeTeamColumn,
        type: "string",
        required: false,
        input: false,
        returned: true,
        unique: false,
        index: false,
        bigint: false,
      });
    }
  }
  for (const model of [
    "organization",
    "member",
    "invitation",
    "team",
    "teamMember",
    "organizationRole",
  ] as const) {
    const modelSchema = organizationSchema?.[model];
    if (!modelSchema) continue;
    const fields =
      modelSchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            modelSchema.fields,
            model,
            `organization.schema.${model}.fields`,
          );
    const additionalFields =
      modelSchema.additionalFields === undefined
        ? []
        : parseHostAdditionalFields(
            modelSchema.additionalFields,
            `organization.schema.${model}.additionalFields`,
          );
    if (
      modelSchema.modelName !== undefined ||
      fields.length > 0 ||
      additionalFields.length > 0
    ) {
      mappings.push({
        model,
        table: modelSchema.modelName ?? model,
        fields,
        additionalFields,
      });
    }
  }
  const apiKeySchema = profile.apiKey?.schema?.apikey;
  if (apiKeySchema) {
    const fields =
      apiKeySchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            apiKeySchema.fields,
            "apikey",
            "apiKey.schema.apikey.fields",
          );
    if (apiKeySchema.modelName !== undefined || fields.length > 0) {
      mappings.push({
        model: "apikey",
        table: apiKeySchema.modelName ?? "apikey",
        fields,
        additionalFields: [],
      });
    }
  }
  const jwtSchema = profile.jwt?.schema?.jwks;
  if (jwtSchema) {
    const fields =
      jwtSchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            jwtSchema.fields,
            "jwks",
            "jwt.schema.jwks.fields",
          );
    if (jwtSchema.modelName !== undefined || fields.length > 0) {
      mappings.push({
        model: "jwks",
        table: jwtSchema.modelName ?? "jwks",
        fields,
        additionalFields: [],
      });
    }
  }
  const passkeySchema = profile.passkey?.schema?.passkey;
  if (passkeySchema) {
    const fields =
      passkeySchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            passkeySchema.fields,
            "passkey",
            "passkey.schema.passkey.fields",
          );
    if (passkeySchema.modelName !== undefined || fields.length > 0) {
      mappings.push({
        model: "passkey",
        table: passkeySchema.modelName ?? "passkey",
        fields,
        additionalFields: [],
      });
    }
  }
  const siweSchema = profile.siwe?.schema?.walletAddress;
  if (siweSchema) {
    const fields =
      siweSchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            siweSchema.fields,
            "walletAddress",
            "siwe.schema.walletAddress.fields",
          );
    if (siweSchema.modelName !== undefined || fields.length > 0) {
      mappings.push({
        model: "walletAddress",
        table: siweSchema.modelName ?? "walletAddress",
        fields,
        additionalFields: [],
      });
    }
  }
  const deviceCodeSchema =
    profile.deviceAuthorization?.schema?.deviceCode;
  if (deviceCodeSchema) {
    const fields =
      deviceCodeSchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            deviceCodeSchema.fields,
            "deviceCode",
            "deviceAuthorization.schema.deviceCode.fields",
          );
    if (deviceCodeSchema.modelName !== undefined || fields.length > 0) {
      mappings.push({
        model: "deviceCode",
        table: deviceCodeSchema.modelName ?? "deviceCode",
        fields,
        additionalFields: [],
      });
    }
  }
  for (const model of [
    "oauthClient",
    "oauthConsent",
    "oauthClientAssertion",
    "oauthRefreshToken",
    "oauthAccessToken",
    "oauthResource",
    "oauthClientResource",
  ] as const) {
    const modelSchema = profile.oauthProvider?.schema?.[model];
    if (!modelSchema) continue;
    const fields =
      modelSchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            modelSchema.fields,
            model,
            `oauthProvider.schema.${model}.fields`,
          );
    if (modelSchema.modelName !== undefined || fields.length > 0) {
      mappings.push({
        model,
        table: modelSchema.modelName ?? model,
        fields,
        additionalFields: [],
      });
    }
  }
  if (profile.scim?.schema !== undefined) {
    for (const [model, schema] of Object.entries(profile.scim.schema)) {
      if (!schema) continue;
      const fields =
        schema.fields === undefined
          ? []
          : parseHostFieldMappings(
              schema.fields,
              model,
              `scim.schema.${model}.fields`,
            );
      if (schema.modelName !== undefined || fields.length > 0) {
        mappings.push({
          model,
          table: schema.modelName ?? model,
          fields,
          additionalFields: [],
        });
      }
    }
  }
  const ssoProviderSchema = profile.sso?.schema?.ssoProvider;
  if (ssoProviderSchema) {
    const fields =
      ssoProviderSchema.fields === undefined
        ? []
        : parseHostFieldMappings(
            ssoProviderSchema.fields,
            "ssoProvider",
            "sso.schema.ssoProvider.fields",
          );
    const additionalFields =
      ssoProviderSchema.additionalFields === undefined
        ? []
        : parseHostAdditionalFields(
            ssoProviderSchema.additionalFields,
            "sso.schema.ssoProvider.additionalFields",
          );
    if (
      ssoProviderSchema.modelName !== undefined ||
      fields.length > 0 ||
      additionalFields.length > 0
    ) {
      mappings.push({
        model: "ssoProvider",
        table: ssoProviderSchema.modelName ?? "ssoProvider",
        fields,
        additionalFields,
      });
    }
  }
  return mappings;
}

function hostIdGeneration(profile: Profile): {
  idGeneration: "text" | "uuid" | "serial" | "configured";
  generator?: Exclude<GenerateIdFixture, "text" | "uuid" | "serial">;
} {
  const options = profile.options as Record<string, unknown>;
  const fixture = validateGenerateIdOption(options);
  if (fixture === undefined || fixture === "text") {
    return { idGeneration: "text" };
  }
  if (fixture === "uuid" || fixture === "serial") {
    return { idGeneration: fixture };
  }
  return { idGeneration: "configured", generator: fixture };
}

function tomlString(value: string): string {
  return JSON.stringify(value);
}

type HostVerificationOptions = {
  storeInDatabase: boolean;
  disableCleanup: boolean;
  storeIdentifier: NormalizedVerificationStoreIdentifier;
};

function hostVerificationOptions(profile: Profile): HostVerificationOptions {
  const options = profile.options as Record<string, unknown>;
  const result: HostVerificationOptions = {
    storeInDatabase: true,
    disableCleanup: false,
    storeIdentifier: {
      default: { mode: "plain", salt: "" },
      overrides: [],
    },
  };
  const raw = options.verification;
  if (raw === undefined) return result;
  const record = requireRecord(raw, "options.verification");
  if (record.storeInDatabase !== undefined) {
    if (typeof record.storeInDatabase !== "boolean") {
      throw new Error("options.verification.storeInDatabase must be a boolean");
    }
    result.storeInDatabase = record.storeInDatabase;
  }
  if (record.disableCleanup !== undefined) {
    if (typeof record.disableCleanup !== "boolean") {
      throw new Error("options.verification.disableCleanup must be a boolean");
    }
    result.disableCleanup = record.disableCleanup;
  }
  if (record.storeIdentifier !== undefined) {
    result.storeIdentifier = parseVerificationStoreIdentifier(
      record.storeIdentifier,
      "options.verification.storeIdentifier",
    );
  }
  return result;
}

type HostCookieAttributes = {
  path: string | null;
  domain: string | null;
  secure: boolean;
  httpOnly: boolean;
  sameSite: "strict" | "lax" | "none";
  partitioned: boolean;
  maxAge: number | null;
};

type HostCookieSettings = {
  securePrefix: string;
  sessionTokenName: string;
  sessionDataName: string;
  accountDataName: string;
  dontRememberName: string;
  stateName: string;
  oauthStateName: string;
  popupName: string;
  sessionToken: HostCookieAttributes;
  sessionData: HostCookieAttributes;
  accountData: HostCookieAttributes;
  dontRemember: HostCookieAttributes;
  state: HostCookieAttributes;
  oauthState: HostCookieAttributes;
  popup: HostCookieAttributes;
};

function defaultHostCookieAttributes(): HostCookieAttributes {
  return {
    path: "/",
    domain: null,
    secure: false,
    httpOnly: true,
    sameSite: "lax",
    partitioned: false,
    maxAge: null,
  };
}

function parseCookieAttributePatch(
  value: unknown,
  label: string,
): Partial<HostCookieAttributes> {
  const record = requireRecord(value, label);
  rejectUnknownKeys(
    record,
    ["path", "domain", "secure", "httpOnly", "sameSite", "partitioned", "maxAge"],
    label,
  );
  const out: Partial<HostCookieAttributes> = {};
  if (record.path !== undefined) {
    if (record.path !== null && typeof record.path !== "string") {
      throw new Error(`${label}.path must be a string or null`);
    }
    out.path = record.path === null || record.path === "" ? null : record.path;
  }
  if (record.domain !== undefined) {
    if (record.domain !== null && typeof record.domain !== "string") {
      throw new Error(`${label}.domain must be a string or null`);
    }
    out.domain =
      record.domain === null || record.domain === "" ? null : record.domain;
  }
  if (record.secure !== undefined) {
    if (typeof record.secure !== "boolean") {
      throw new Error(`${label}.secure must be a boolean`);
    }
    out.secure = record.secure;
  }
  if (record.httpOnly !== undefined) {
    if (typeof record.httpOnly !== "boolean") {
      throw new Error(`${label}.httpOnly must be a boolean`);
    }
    out.httpOnly = record.httpOnly;
  }
  if (record.sameSite !== undefined) {
    if (
      record.sameSite !== "strict" &&
      record.sameSite !== "lax" &&
      record.sameSite !== "none"
    ) {
      throw new Error(`${label}.sameSite must be strict, lax, or none`);
    }
    out.sameSite = record.sameSite;
  }
  if (record.partitioned !== undefined) {
    if (typeof record.partitioned !== "boolean") {
      throw new Error(`${label}.partitioned must be a boolean`);
    }
    out.partitioned = record.partitioned;
  }
  if (record.maxAge !== undefined) {
    if (record.maxAge === null) {
      out.maxAge = null;
    } else {
      out.maxAge = nonNegativeInteger(record.maxAge, `${label}.maxAge`);
      if (out.maxAge > 34560000) {
        throw new Error(`${label}.maxAge must be at most 34560000`);
      }
    }
  }
  return out;
}

function hostCookieSettings(
  profile: Profile,
  sessionOptions: HostSessionOptions,
): HostCookieSettings {
  const options = profile.options as Record<string, unknown>;
  const advanced = options.advanced === undefined
    ? {}
    : requireRecord(options.advanced, "options.advanced");
  let prefix = "better-auth";
  if (advanced.cookiePrefix !== undefined) {
    if (typeof advanced.cookiePrefix !== "string" || advanced.cookiePrefix.length === 0) {
      throw new Error("options.advanced.cookiePrefix must be a non-empty string");
    }
    if (/[;\s\u0000-\u001f\u007f]/.test(advanced.cookiePrefix)) {
      throw new Error("options.advanced.cookiePrefix is invalid");
    }
    prefix = advanced.cookiePrefix;
  }
  let secure = false;
  if (advanced.useSecureCookies !== undefined) {
    if (typeof advanced.useSecureCookies !== "boolean") {
      throw new Error("options.advanced.useSecureCookies must be a boolean");
    }
    secure = advanced.useSecureCookies;
  } else {
    const dynamicProto =
      profile.dynamicBaseURL?.protocol ??
      (typeof (profile.options as Record<string, unknown>).baseURL ===
        "object" &&
      (profile.options as Record<string, unknown>).baseURL !== null
        ? (
            (profile.options as Record<string, unknown>).baseURL as Record<
              string,
              unknown
            >
          ).protocol
        : undefined);
    if (dynamicProto === "https") secure = true;
    else if (dynamicProto === "http") secure = false;
  }
  let crossDomainEnabled = false;
  let crossDomain: string | null = null;
  if (advanced.crossSubDomainCookies !== undefined) {
    const cross = requireRecord(
      advanced.crossSubDomainCookies,
      "options.advanced.crossSubDomainCookies",
    );
    rejectUnknownKeys(
      cross,
      ["enabled", "domain", "additionalCookies"],
      "options.advanced.crossSubDomainCookies",
    );
    if (cross.enabled !== undefined) {
      if (typeof cross.enabled !== "boolean") {
        throw new Error(
          "options.advanced.crossSubDomainCookies.enabled must be a boolean",
        );
      }
      crossDomainEnabled = cross.enabled;
    }
    if (cross.domain !== undefined) {
      if (typeof cross.domain !== "string" || cross.domain.length === 0) {
        throw new Error(
          "options.advanced.crossSubDomainCookies.domain must be a non-empty string",
        );
      }
      crossDomain = cross.domain;
    }
    if (crossDomainEnabled && crossDomain === null) {
      crossDomain = new URL(profile.origin).hostname;
    }
  }
  const defaultPatch =
    advanced.defaultCookieAttributes === undefined
      ? {}
      : parseCookieAttributePatch(
          advanced.defaultCookieAttributes,
          "options.advanced.defaultCookieAttributes",
        );
  const cookiesRecord =
    advanced.cookies === undefined
      ? {}
      : requireRecord(advanced.cookies, "options.advanced.cookies");
  rejectUnknownKeys(
    cookiesRecord,
    [
      "session_token",
      "session_data",
      "account_data",
      "dont_remember",
      "state",
      "oauth_state",
      "oauth_popup",
    ],
    "options.advanced.cookies",
  );
  type CookieEntry = { name?: string | undefined; attributes: Partial<HostCookieAttributes> };
  const entries: Record<string, CookieEntry> = {};
  for (const key of [
    "session_token",
    "session_data",
    "account_data",
    "dont_remember",
    "state",
    "oauth_state",
    "oauth_popup",
  ]) {
    const raw = cookiesRecord[key];
    if (raw === undefined) {
      entries[key] = { attributes: {} };
      continue;
    }
    const record = requireRecord(raw, `options.advanced.cookies.${key}`);
    rejectUnknownKeys(
      record,
      ["name", "attributes"],
      `options.advanced.cookies.${key}`,
    );
    let name: string | undefined;
    if (record.name !== undefined) {
      if (typeof record.name !== "string" || record.name.length === 0) {
        throw new Error(
          `options.advanced.cookies.${key}.name must be a non-empty string`,
        );
      }
      name = record.name;
    }
    const attributes =
      record.attributes === undefined
        ? {}
        : parseCookieAttributePatch(
            record.attributes,
            `options.advanced.cookies.${key}.attributes`,
          );
    entries[key] = { name, attributes };
  }
  const base = defaultHostCookieAttributes();
  base.secure = secure;
  if (crossDomainEnabled && crossDomain !== null) base.domain = crossDomain;
  const apply = (
    maxAge: number | null,
    key: string,
  ): HostCookieAttributes => {
    const merged: HostCookieAttributes = {
      ...base,
      ...defaultPatch,
      maxAge,
      ...entries[key]!.attributes,
    };
    return merged;
  };
  const sessionToken = apply(sessionOptions.expiresIn, "session_token");
  if (
    sessionToken.maxAge !== sessionOptions.expiresIn &&
    entries.session_token!.attributes.maxAge !== undefined
  ) {
    throw new Error(
      "options.advanced.cookies.session_token.attributes.maxAge must match options.session.expiresIn",
    );
  }
  sessionToken.maxAge = sessionOptions.expiresIn;
  const sessionData = apply(sessionOptions.cookieCacheMaxAge, "session_data");
  const accountData = apply(sessionOptions.cookieCacheMaxAge, "account_data");
  const dontRemember = apply(null, "dont_remember");
  const state = apply(null, "state");
  const oauthState = apply(null, "oauth_state");
  const popup = apply(null, "oauth_popup");
  const rawName = (key: string, fallbackLeaf: string): string =>
    entries[key]!.name ?? `${prefix}.${fallbackLeaf}`;
  return {
    securePrefix: secure ? "__Secure-" : "",
    sessionTokenName: rawName("session_token", "session_token"),
    sessionDataName: rawName("session_data", "session_data"),
    accountDataName: rawName("account_data", "account_data"),
    dontRememberName: rawName("dont_remember", "dont_remember"),
    stateName: rawName("state", "state"),
    oauthStateName: rawName("oauth_state", "oauth_state"),
    popupName: rawName("oauth_popup", "oauth_popup"),
    sessionToken,
    sessionData,
    accountData,
    dontRemember,
    state,
    oauthState,
    popup,
  };
}

function cookieAttributeLines(
  attributes: HostCookieAttributes,
  label: string,
): string[] {
  return [
    `[auth.cookies.${label}]`,
    `path = ${JSON.stringify(attributes.path ?? "")}`,
    `domain = ${JSON.stringify(attributes.domain ?? "")}`,
    `secure = ${attributes.secure ? "true" : "false"}`,
    `http_only = ${attributes.httpOnly ? "true" : "false"}`,
    `same_site = ${JSON.stringify(attributes.sameSite)}`,
    `partitioned = ${attributes.partitioned ? "true" : "false"}`,
    ...(attributes.maxAge === null
      ? []
      : [`max_age = ${attributes.maxAge}`]),
  ];
}

type HostEmailVerificationOptions = {
  enabled: boolean;
  expiresIn: number;
  sendOnSignUp?: boolean;
  sendOnSignIn: boolean;
  autoSignInAfterVerification: boolean;
  sendVerificationEmail: boolean;
  template: string;
  effects: string[];
  beforeEffects: string[];
  afterEffects: string[];
};

type HostDeliveryFixture = {
  name: string;
  channel: string;
  template: string;
};

function hostEmailVerificationOptions(
  profile: Profile,
  verificationFixtures: readonly ProfileDeliveryFixture[],
  hookFixtures: readonly ProfileHookFixture[],
): HostEmailVerificationOptions {
  const options = profile.options as Record<string, unknown>;
  const raw = options.emailVerification;
  let enabled = false;
  let expiresIn = 3600;
  let sendOnSignUp: boolean | undefined;
  let sendOnSignIn = false;
  let autoSignInAfterVerification = false;
  let explicitEnabled = false;
  if (raw !== undefined) {
    const record = requireRecord(raw, "options.emailVerification");
    for (const key of [
      "sendVerificationEmail",
      "beforeEmailVerification",
      "afterEmailVerification",
    ]) {
      if (record[key] !== undefined) {
        throw new Error(
          `Blood host does not support options.emailVerification.${key} callback; use effects fixtures and host services`,
        );
      }
    }
    rejectUnknownKeys(
      record,
      [
        "enabled",
        "expiresIn",
        "sendOnSignUp",
        "sendOnSignIn",
        "autoSignInAfterVerification",
      ],
      "options.emailVerification",
    );
    if (record.enabled !== undefined) {
      if (typeof record.enabled !== "boolean") {
        throw new Error("options.emailVerification.enabled must be a boolean");
      }
      explicitEnabled = true;
      enabled = record.enabled;
    }
    if (record.expiresIn !== undefined) {
      if (
        typeof record.expiresIn !== "number" ||
        !Number.isInteger(record.expiresIn) ||
        record.expiresIn <= 0 ||
        record.expiresIn > 315_576_000
      ) {
        throw new Error(
          "options.emailVerification.expiresIn must be a positive integer",
        );
      }
      expiresIn = record.expiresIn;
    }
    if (record.sendOnSignUp !== undefined) {
      if (typeof record.sendOnSignUp !== "boolean") {
        throw new Error(
          "options.emailVerification.sendOnSignUp must be a boolean",
        );
      }
      sendOnSignUp = record.sendOnSignUp;
    }
    if (record.sendOnSignIn !== undefined) {
      if (typeof record.sendOnSignIn !== "boolean") {
        throw new Error(
          "options.emailVerification.sendOnSignIn must be a boolean",
        );
      }
      sendOnSignIn = record.sendOnSignIn;
    }
    if (record.autoSignInAfterVerification !== undefined) {
      if (typeof record.autoSignInAfterVerification !== "boolean") {
        throw new Error(
          "options.emailVerification.autoSignInAfterVerification must be a boolean",
        );
      }
      autoSignInAfterVerification = record.autoSignInAfterVerification;
    }
  }
  const beforeEffects = hookFixtures
    .filter((hook) => hook.hook === "emailVerification.before")
    .map((hook) => hook.name);
  const afterEffects = hookFixtures
    .filter((hook) => hook.hook === "emailVerification.after")
    .map((hook) => hook.name);
  if (!explicitEnabled) {
    if (
      verificationFixtures.length > 0 ||
      beforeEffects.length > 0 ||
      afterEffects.length > 0 ||
      (raw !== undefined &&
        (sendOnSignUp !== undefined ||
          sendOnSignIn ||
          autoSignInAfterVerification ||
          expiresIn !== 3600))
    ) {
      enabled = true;
    }
  }
  const sendVerificationEmail = verificationFixtures.length > 0;
  let template = "";
  if (sendVerificationEmail) {
    const first = verificationFixtures[0] as { template?: string };
    template = first.template ?? "email.verification";
    for (const fixture of verificationFixtures) {
      const current = (fixture as { template?: string }).template ?? "email.verification";
      if (current !== template) {
        throw new Error(
          "Blood host requires all emailVerification fixtures to share one delivery template",
        );
      }
    }
  }
  return {
    enabled,
    expiresIn,
    ...(sendOnSignUp !== undefined ? { sendOnSignUp } : {}),
    sendOnSignIn,
    autoSignInAfterVerification,
    sendVerificationEmail,
    template,
    effects: verificationFixtures.map((fixture) => fixture.name),
    beforeEffects,
    afterEffects,
  };
}

function hostChangeEmailOptions(
  profile: Profile,
  confirmationFixtures: readonly ProfileDeliveryFixture[],
): {
  enabled: boolean;
  updateWithoutVerification: boolean;
  sendConfirmation: boolean;
  template: string;
  effects: string[];
} {
  const options = profile.options as Record<string, unknown>;
  let enabled = false;
  let updateWithoutVerification = false;
  const rawUser = options.user;
  if (rawUser !== undefined) {
    const user = requireRecord(rawUser, "options.user");
    if (user.changeEmail !== undefined) {
      const change = requireRecord(user.changeEmail, "options.user.changeEmail");
      if (change.sendChangeEmailConfirmation !== undefined) {
        throw new Error(
          "Blood host does not support options.user.changeEmail.sendChangeEmailConfirmation callback; use effects fixtures and host services",
        );
      }
      rejectUnknownKeys(
        change,
        ["enabled", "updateEmailWithoutVerification"],
        "options.user.changeEmail",
      );
      if (change.enabled !== undefined) {
        if (typeof change.enabled !== "boolean") {
          throw new Error("options.user.changeEmail.enabled must be a boolean");
        }
        enabled = change.enabled;
      }
      if (change.updateEmailWithoutVerification !== undefined) {
        if (typeof change.updateEmailWithoutVerification !== "boolean") {
          throw new Error(
            "options.user.changeEmail.updateEmailWithoutVerification must be a boolean",
          );
        }
        updateWithoutVerification = change.updateEmailWithoutVerification;
      }
    }
  }
  const sendConfirmation = confirmationFixtures.length > 0;
  let template = "";
  if (sendConfirmation) {
    const first = confirmationFixtures[0] as { template?: string };
    template = first.template ?? "email.change_email_confirmation";
    for (const fixture of confirmationFixtures) {
      const current =
        (fixture as { template?: string }).template ??
        "email.change_email_confirmation";
      if (current !== template) {
        throw new Error(
          "Blood host requires all changeEmailConfirmation fixtures to share one delivery template",
        );
      }
    }
  }
  return {
    enabled,
    updateWithoutVerification,
    sendConfirmation,
    template,
    effects: confirmationFixtures.map((fixture) => fixture.name),
  };
}

type HostOnApiErrorOptions = {
  errorURL?: string;
  production: boolean;
  customize?: Record<string, unknown>;
};

function validateHostErrorURL(value: string): boolean {
  if (value.length === 0) return false;
  if (value.startsWith("/")) {
    if (value.startsWith("//") || value.startsWith("/\\") || value.includes("\\")) {
      return false;
    }
    try {
      const parsed = new URL(value, "https://better-auth.invalid");
      return parsed.origin === "https://better-auth.invalid";
    } catch {
      return false;
    }
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

type HostUserDeleteOptions = {
  enabled: boolean;
  deleteTokenExpiresIn: number;
  sendVerification: boolean;
  template: string;
  effects: string[];
  beforeHooks: Array<{ name: string; vetoValue?: string }>;
  afterHooks: Array<{ name: string; vetoValue?: string }>;
};

function hostUserDeleteOptions(
  profile: Profile,
  deleteFixtures: readonly ProfileDeliveryFixture[],
  hookFixtures: readonly ProfileHookFixture[],
): HostUserDeleteOptions {
  const options = profile.options as Record<string, unknown>;
  let enabled = false;
  let deleteTokenExpiresIn = 86400;
  const rawUser = options.user;
  if (rawUser !== undefined) {
    const user = requireRecord(rawUser, "options.user");
    if (user.deleteUser !== undefined) {
      const record = requireRecord(user.deleteUser, "options.user.deleteUser");
      for (const key of [
        "sendDeleteAccountVerification",
        "beforeDelete",
        "afterDelete",
      ]) {
        if (record[key] !== undefined) {
          throw new Error(
            `Blood host does not support options.user.deleteUser.${key} callback; use effects fixtures and host services`,
          );
        }
      }
      rejectUnknownKeys(
        record,
        ["enabled", "deleteTokenExpiresIn"],
        "options.user.deleteUser",
      );
      if (record.enabled !== undefined) {
        if (typeof record.enabled !== "boolean") {
          throw new Error("options.user.deleteUser.enabled must be a boolean");
        }
        enabled = record.enabled;
      }
      if (record.deleteTokenExpiresIn !== undefined) {
        if (
          typeof record.deleteTokenExpiresIn !== "number" ||
          !Number.isInteger(record.deleteTokenExpiresIn) ||
          record.deleteTokenExpiresIn < 0 ||
          record.deleteTokenExpiresIn > 315_576_000
        ) {
          throw new Error(
            "options.user.deleteUser.deleteTokenExpiresIn must be a non-negative integer",
          );
        }
        deleteTokenExpiresIn = record.deleteTokenExpiresIn;
      }
    }
  }
  const sendVerification = deleteFixtures.length > 0;
  if (sendVerification && !enabled) {
    throw new Error(
      "Blood host delete verification fixture requires options.user.deleteUser.enabled",
    );
  }
  let template = "";
  if (sendVerification) {
    const first = deleteFixtures[0] as { template?: string };
    template = first.template ?? "email.delete_account";
    for (const fixture of deleteFixtures) {
      const current = (fixture as { template?: string }).template ?? "email.delete_account";
      if (current !== template) {
        throw new Error(
          "Blood host requires all deleteAccountVerification fixtures to share one delivery template",
        );
      }
    }
  }
  const mapHooks = (
    hookName: "user.delete.before" | "user.delete.after",
  ): Array<{ name: string; vetoValue?: string }> =>
    hookFixtures
      .filter((hook) => hook.hook === hookName)
      .map((hook) => {
        if (typeof hook.name !== "string" || hook.name.length === 0) {
          throw new Error("Blood host delete hook name must be non-empty");
        }
        if ("vetoValue" in hook && hook.vetoValue !== undefined) {
          if (
            typeof hook.vetoValue !== "string" ||
            hook.vetoValue.length === 0 ||
            hook.vetoValue.length > 512 ||
            /[\u0000-\u001f\u007f]/.test(hook.vetoValue)
          ) {
            throw new Error("Blood host delete hook vetoValue is invalid");
          }
          return { name: hook.name, vetoValue: hook.vetoValue };
        }
        return { name: hook.name };
      });
  return {
    enabled,
    deleteTokenExpiresIn,
    sendVerification,
    template,
    effects: deleteFixtures.map((fixture) => fixture.name),
    beforeHooks: mapHooks("user.delete.before"),
    afterHooks: mapHooks("user.delete.after"),
  };
}

function hostOnApiErrorOptions(profile: Profile): HostOnApiErrorOptions {
  const nodeEnv = (profile as { nodeEnv?: unknown }).nodeEnv;
  if (nodeEnv !== undefined && nodeEnv !== "test" && nodeEnv !== "production") {
    throw new Error("Profile nodeEnv must be test or production");
  }
  const production = nodeEnv === "production";
  const options = profile.options as Record<string, unknown>;
  const raw = options.onAPIError;
  if (raw === undefined) {
    return { production };
  }
  const record = requireRecord(raw, "options.onAPIError");
  for (const key of Object.keys(record)) {
    if (key === "throw" || key === "onError") {
      throw new Error(
        `Blood host does not support options.onAPIError.${key} callback`,
      );
    }
    if (key !== "errorURL" && key !== "customizeDefaultErrorPage") {
      throw new Error(`Blood host does not support options.onAPIError.${key}`);
    }
  }
  let errorURL: string | undefined;
  if (record.errorURL !== undefined) {
    if (typeof record.errorURL !== "string" || record.errorURL.length === 0) {
      throw new Error("options.onAPIError.errorURL must be a non-empty string");
    }
    if (!validateHostErrorURL(record.errorURL)) {
      throw new Error("options.onAPIError.errorURL must be a valid URL");
    }
    errorURL = record.errorURL;
  }
  let customize: Record<string, unknown> | undefined;
  if (record.customizeDefaultErrorPage !== undefined) {
    const custom = requireRecord(
      record.customizeDefaultErrorPage,
      "options.onAPIError.customizeDefaultErrorPage",
    );
    rejectUnknownKeys(
      custom,
      [
        "colors",
        "size",
        "font",
        "disableTitleBorder",
        "disableCornerDecorations",
        "disableBackgroundGrid",
      ],
      "options.onAPIError.customizeDefaultErrorPage",
    );
    const stringSections: Array<[string, readonly string[]]> = [
      [
        "colors",
        [
          "background",
          "foreground",
          "primary",
          "primaryForeground",
          "mutedForeground",
          "border",
          "destructive",
          "titleBorder",
          "titleColor",
          "gridColor",
          "cardBackground",
          "cornerBorder",
        ],
      ],
      [
        "size",
        [
          "radiusSm",
          "radiusMd",
          "radiusLg",
          "textSm",
          "text2xl",
          "text4xl",
          "text6xl",
        ],
      ],
      ["font", ["defaultFamily", "monoFamily"]],
    ];
    for (const [section, keys] of stringSections) {
      if (custom[section] !== undefined) {
        const nested = requireRecord(
          custom[section],
          `options.onAPIError.customizeDefaultErrorPage.${section}`,
        );
        rejectUnknownKeys(
          nested,
          keys,
          `options.onAPIError.customizeDefaultErrorPage.${section}`,
        );
        for (const [key, value] of Object.entries(nested)) {
          if (typeof value !== "string" || value.length > 4096) {
            throw new Error(
              `options.onAPIError.customizeDefaultErrorPage.${section}.${key} must be a bounded string`,
            );
          }
        }
      }
    }
    for (const flag of [
      "disableTitleBorder",
      "disableCornerDecorations",
      "disableBackgroundGrid",
    ] as const) {
      if (custom[flag] !== undefined && typeof custom[flag] !== "boolean") {
        throw new Error(
          `options.onAPIError.customizeDefaultErrorPage.${flag} must be a boolean`,
        );
      }
    }
    customize = custom;
  }
  return {
    ...(errorURL !== undefined ? { errorURL } : {}),
    production,
    ...(customize !== undefined ? { customize } : {}),
  };
}

type HostAccountOptions = {
  storeAccountCookie: boolean;
  storeStateStrategy: "database" | "cookie";
  skipStateCookieCheck: boolean;
  updateAccountOnSignIn: boolean;
  encryptOAuthTokens: boolean;
  accountLinking: {
    enabled: boolean;
    disableImplicitLinking: boolean;
    requireLocalEmailVerified: boolean;
    allowDifferentEmails: boolean;
    trustedProviders: string[];
    allowUnlinkingAll: boolean;
    updateUserInfoOnLink: boolean;
  };
  validateUserInfo: {
    action: string;
    method: string;
    providerId: string;
    errorCode: string;
    errorDescription: string;
    throwMessage: string;
  } | null;
};

function hostAccountOptions(profile: Profile): HostAccountOptions {
  const result: HostAccountOptions = {
    storeAccountCookie: false,
    storeStateStrategy: "database",
    skipStateCookieCheck: false,
    updateAccountOnSignIn: true,
    encryptOAuthTokens: false,
    accountLinking: {
      enabled: true,
      disableImplicitLinking: false,
      requireLocalEmailVerified: true,
      allowDifferentEmails: false,
      trustedProviders: [],
      allowUnlinkingAll: false,
      updateUserInfoOnLink: false,
    },
    validateUserInfo: null,
  };
  const rawAccount = (profile.options as Record<string, unknown>).account;
  result.validateUserInfo = hostValidateUserInfo(profile);
  if (rawAccount === undefined) return result;
  const account = requireRecord(rawAccount, "options.account");
  for (const key of [
    "storeAccountCookie",
    "skipStateCookieCheck",
    "updateAccountOnSignIn",
    "encryptOAuthTokens",
  ] as const) {
    if (account[key] !== undefined) {
      if (typeof account[key] !== "boolean") {
        throw new Error(`options.account.${key} must be a boolean`);
      }
      result[key] = account[key] as boolean;
    }
  }
  if (account.storeStateStrategy !== undefined) {
    if (
      account.storeStateStrategy !== "database" &&
      account.storeStateStrategy !== "cookie"
    ) {
      throw new Error(
        "options.account.storeStateStrategy must be database or cookie",
      );
    }
    result.storeStateStrategy = account.storeStateStrategy;
  }
  if (account.accountLinking !== undefined) {
    const linking = requireRecord(
      account.accountLinking,
      "options.account.accountLinking",
    );
    rejectUnknownKeys(
      linking,
      [
        "enabled",
        "disableImplicitLinking",
        "requireLocalEmailVerified",
        "allowDifferentEmails",
        "trustedProviders",
        "allowUnlinkingAll",
        "updateUserInfoOnLink",
      ],
      "options.account.accountLinking",
    );
    for (const key of [
      "enabled",
      "disableImplicitLinking",
      "requireLocalEmailVerified",
      "allowDifferentEmails",
      "allowUnlinkingAll",
      "updateUserInfoOnLink",
    ] as const) {
      if (linking[key] !== undefined) {
        if (typeof linking[key] !== "boolean") {
          throw new Error(
            `options.account.accountLinking.${key} must be a boolean`,
          );
        }
        result.accountLinking[key] = linking[key] as boolean;
      }
    }
    if (linking.trustedProviders !== undefined) {
      result.accountLinking.trustedProviders = stringArray(
        linking.trustedProviders,
        "options.account.accountLinking.trustedProviders",
      );
    }
  }
  return result;
}

function hostValidateUserInfo(profile: Profile): HostAccountOptions["validateUserInfo"] {
  const rawUser = (profile.options as Record<string, unknown>).user;
  if (rawUser === undefined) return null;
  const user = requireRecord(rawUser, "options.user");
  const raw = user.validateUserInfo;
  if (raw === undefined) return null;
  if (typeof raw === "function") {
    throw new Error("Blood host does not support options.user.validateUserInfo callback; use a typed fixture");
  }
  const fixture = requireRecord(raw, "options.user.validateUserInfo");
  rejectUnknownKeys(
    fixture,
    ["action", "method", "providerId", "errorCode", "errorDescription", "throwMessage"],
    "options.user.validateUserInfo",
  );
  const str = (key: string): string => {
    const value = fixture[key];
    if (value === undefined) return "";
    if (typeof value !== "string") {
      throw new Error(`options.user.validateUserInfo.${key} must be a string`);
    }
    return value;
  };
  return {
    action: str("action"),
    method: str("method"),
    providerId: str("providerId"),
    errorCode: str("errorCode"),
    errorDescription: str("errorDescription"),
    throwMessage: str("throwMessage"),
  };
}

type HostOAuthOptions = {
  allowPrivateIps: boolean;
  trustRootsEnv?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
  serverContextJson?: string;
  providers?: Record<string, ProfileOAuthProvider>;
  oneTap?: ProfileOneTapConfig;
  github?: {
    clientIdEnv: string;
    clientSecretEnv: string;
    authorizationEndpointEnv?: string;
    tokenEndpointEnv?: string;
    userEndpointEnv?: string;
    emailsEndpointEnv?: string;
    disableDefaultScope: boolean;
    scope: string[];
    prompt?: string;
    disableImplicitSignUp: boolean;
    disableSignUp: boolean;
    requireEmailVerification: boolean;
    overrideUserInfoOnSignIn: boolean;
    issuer?: string;
    requiresIdTokenNonce: boolean;
    timeoutMs: number;
    maxResponseBytes: number;
    userFieldMappings: Array<{ source: string; target: string }>;
    accountFieldMappings: Array<{ source: string; target: string }>;
  };
};

const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

function hostOAuthFieldMappings(
  value: unknown,
  label: string,
): Array<{ source: string; target: string }> {
  if (!Array.isArray(value)) {
    throw new Error(`${label} must be an array`);
  }
  return value.map((entry, index) => {
    const mapping = requireRecord(entry, `${label}[${index}]`);
    rejectUnknownKeys(
      mapping,
      ["source", "target"],
      `${label}[${index}]`,
    );
    for (const key of ["source", "target"] as const) {
      if (
        typeof mapping[key] !== "string" ||
        mapping[key].length === 0 ||
        mapping[key].length > 128
      ) {
        throw new Error(`${label}[${index}].${key} must be a bounded string`);
      }
    }
    return {
      source: mapping.source as string,
      target: mapping.target as string,
    };
  });
}

function hostOAuthOptions(profile: Profile): HostOAuthOptions | null {
  const raw = (profile as { oauth?: unknown }).oauth;
  if (raw === undefined) return null;
  const oauth = requireRecord(raw, "oauth");
  rejectUnknownKeys(
    oauth,
    [
      "github",
      "providers",
      "serverContext",
      "allowPrivateIps",
      "trustRootsEnv",
      "timeoutMs",
      "maxResponseBytes",
    ],
    "oauth",
  );
  const result: HostOAuthOptions = { allowPrivateIps: false };
  if (oauth.allowPrivateIps !== undefined) {
    if (typeof oauth.allowPrivateIps !== "boolean") {
      throw new Error("oauth.allowPrivateIps must be a boolean");
    }
    result.allowPrivateIps = oauth.allowPrivateIps;
  }
  if (oauth.trustRootsEnv !== undefined) {
    if (
      typeof oauth.trustRootsEnv !== "string" ||
      !ENV_NAME_PATTERN.test(oauth.trustRootsEnv)
    ) {
      throw new Error("oauth.trustRootsEnv must be an environment variable name");
    }
    result.trustRootsEnv = oauth.trustRootsEnv;
  }
  if (oauth.timeoutMs !== undefined) {
    result.timeoutMs = positiveInteger(oauth.timeoutMs, "oauth.timeoutMs");
  }
  if (oauth.maxResponseBytes !== undefined) {
    result.maxResponseBytes = positiveInteger(
      oauth.maxResponseBytes,
      "oauth.maxResponseBytes",
    );
  }
  if (oauth.serverContext !== undefined) {
    const context = requireRecord(oauth.serverContext, "oauth.serverContext");
    result.serverContextJson = JSON.stringify(context);
  }
  if (oauth.github !== undefined) {
    const github = requireRecord(oauth.github, "oauth.github");
    for (const callback of [
      "mapProfileToUser",
      "getUserInfo",
      "getAccountFields",
      "refreshAccessToken",
      "verifyIdToken",
    ]) {
      if (github[callback] !== undefined) {
        throw new Error(
          `Blood host does not support oauth.github.${callback} callback`,
        );
      }
    }
    rejectUnknownKeys(
      github,
      [
        "clientIdEnv",
        "clientSecretEnv",
        "authorizationEndpointEnv",
        "tokenEndpointEnv",
        "userEndpointEnv",
        "emailsEndpointEnv",
        "disableDefaultScope",
        "scope",
        "prompt",
        "disableImplicitSignUp",
        "disableSignUp",
        "requireEmailVerification",
        "overrideUserInfoOnSignIn",
        "issuer",
        "requiresIdTokenNonce",
        "userFieldMappings",
        "accountFieldMappings",
      ],
      "oauth.github",
    );
    const envField = (key: string, required: boolean): string | undefined => {
      const value = github[key];
      if (value === undefined) {
        if (required) throw new Error(`oauth.github.${key} is required`);
        return undefined;
      }
      if (typeof value !== "string" || !ENV_NAME_PATTERN.test(value)) {
        throw new Error(
          `oauth.github.${key} must be an environment variable name`,
        );
      }
      return value;
    };
    const provider: NonNullable<HostOAuthOptions["github"]> = {
      clientIdEnv: envField("clientIdEnv", true)!,
      clientSecretEnv: envField("clientSecretEnv", true)!,
      disableDefaultScope: false,
      scope: [],
      disableImplicitSignUp: false,
      disableSignUp: false,
      requireEmailVerification: false,
      overrideUserInfoOnSignIn: false,
      requiresIdTokenNonce: false,
      timeoutMs: result.timeoutMs ?? 5000,
      maxResponseBytes: result.maxResponseBytes ?? 65536,
      userFieldMappings: [],
      accountFieldMappings: [],
    };
    for (const key of [
      "authorizationEndpointEnv",
      "tokenEndpointEnv",
      "userEndpointEnv",
      "emailsEndpointEnv",
    ] as const) {
      const parsed = envField(key, false);
      if (parsed !== undefined) provider[key] = parsed;
    }
    for (const key of [
      "disableDefaultScope",
      "disableImplicitSignUp",
      "disableSignUp",
      "requireEmailVerification",
      "overrideUserInfoOnSignIn",
      "requiresIdTokenNonce",
    ] as const) {
      if (github[key] !== undefined) {
        if (typeof github[key] !== "boolean") {
          throw new Error(`oauth.github.${key} must be a boolean`);
        }
        provider[key] = github[key] as boolean;
      }
    }
    if (github.scope !== undefined) {
      provider.scope = stringArray(github.scope, "oauth.github.scope");
    }
    if (github.prompt !== undefined) {
      if (
        typeof github.prompt !== "string" ||
        ![
          "select_account",
          "consent",
          "login",
          "none",
          "select_account consent",
        ].includes(github.prompt)
      ) {
        throw new Error("oauth.github.prompt is not supported");
      }
      provider.prompt = github.prompt;
    }
    if (github.issuer !== undefined) {
      if (typeof github.issuer !== "string" || github.issuer.length === 0) {
        throw new Error("oauth.github.issuer must be a non-empty string");
      }
      provider.issuer = github.issuer;
    }
    if (github.userFieldMappings !== undefined) {
      provider.userFieldMappings = hostOAuthFieldMappings(
        github.userFieldMappings,
        "oauth.github.userFieldMappings",
      );
    }
    if (github.accountFieldMappings !== undefined) {
      provider.accountFieldMappings = hostOAuthFieldMappings(
        github.accountFieldMappings,
        "oauth.github.accountFieldMappings",
      );
    }
    if (github.timeoutMs !== undefined) {
      provider.timeoutMs = positiveInteger(
        github.timeoutMs,
        "oauth.github.timeoutMs",
      );
    }
    if (github.maxResponseBytes !== undefined) {
      provider.maxResponseBytes = positiveInteger(
        github.maxResponseBytes,
        "oauth.github.maxResponseBytes",
      );
    }
    result.github = provider;
  }
  if (oauth.providers !== undefined) {
    const parsed = parseOAuthConfig({ providers: oauth.providers });
    if (parsed.providers !== undefined) result.providers = parsed.providers;
  }
  return result;
}

function profileHasAdditionalFields(profile: Profile): boolean {
  const options = profile.options as Record<string, unknown>;
  for (const model of ["user", "session", "account", "verification"]) {
    const raw = options[model];
    if (!isRecord(raw)) continue;
    const additional = raw.additionalFields;
    if (isRecord(additional) && Object.keys(additional).length > 0) {
      return true;
    }
  }
  return false;
}

function apiKeyConfigTomlLines(
  config: ProfileApiKeyConfiguration,
): string[] {
  const lines: string[] = [];
  if (config.configId !== undefined) {
    lines.push(`config_id = ${tomlString(config.configId)}`);
  }
  lines.push(
    `api_key_headers = ${JSON.stringify(config.apiKeyHeaders ?? "x-api-key")}`,
    `disable_key_hashing = ${config.disableKeyHashing ? "true" : "false"}`,
    `starting_characters_should_store = ${(config.startingCharactersConfig?.shouldStore ?? true) ? "true" : "false"}`,
    `starting_characters_length = ${config.startingCharactersConfig?.charactersLength ?? 6}`,
    `default_key_length = ${config.defaultKeyLength ?? 64}`,
  );
  if (config.defaultPrefix !== undefined) {
    lines.push(`default_prefix = ${tomlString(config.defaultPrefix)}`);
  }
  lines.push(
    `maximum_prefix_length = ${config.maximumPrefixLength ?? 32}`,
    `minimum_prefix_length = ${config.minimumPrefixLength ?? 1}`,
    `require_name = ${config.requireName ? "true" : "false"}`,
    `maximum_name_length = ${config.maximumNameLength ?? 32}`,
    `minimum_name_length = ${config.minimumNameLength ?? 1}`,
    `enable_metadata = ${config.enableMetadata ? "true" : "false"}`,
  );
  if (
    config.keyExpiration?.defaultExpiresIn !== undefined &&
    config.keyExpiration.defaultExpiresIn !== null
  ) {
    lines.push(
      `key_expiration_default_expires_in = ${config.keyExpiration.defaultExpiresIn}`,
    );
  }
  lines.push(
    `key_expiration_disable_custom_expires_time = ${config.keyExpiration?.disableCustomExpiresTime ? "true" : "false"}`,
    `key_expiration_max_expires_in = ${config.keyExpiration?.maxExpiresIn ?? 365}`,
    `key_expiration_min_expires_in = ${config.keyExpiration?.minExpiresIn ?? 1}`,
    `rate_limit_enabled = ${(config.rateLimit?.enabled ?? true) ? "true" : "false"}`,
    `rate_limit_time_window = ${config.rateLimit?.timeWindow ?? 86400000}`,
    `rate_limit_max_requests = ${config.rateLimit?.maxRequests ?? 10}`,
    `enable_session_for_api_keys = ${config.enableSessionForAPIKeys ? "true" : "false"}`,
  );
  if (config.permissions?.defaultPermissions !== undefined) {
    lines.push(
      `default_permissions_json = ${tomlString(JSON.stringify(config.permissions.defaultPermissions))}`,
    );
  }
  if (config.keyGenerator !== undefined) {
    lines.push(
      `key_generator_kind = ${tomlString(config.keyGenerator.kind)}`,
      `key_generator_value = ${tomlString(config.keyGenerator.value ?? "")}`,
    );
  }
  lines.push(`references = ${tomlString(config.references ?? "user")}`);
  return lines;
}

function hostConfigToml(
  profile: Profile,
  includeProbeFixtures = true,
): string {
  const sessionOptions = hostSessionOptions(profile);
  const sessionCache = sessionOptions.cookieCacheEnabled;
  const cookieSettings = hostCookieSettings(profile, sessionOptions);
  const accountOptions = hostAccountOptions(profile);
  const storeAccountCookie = accountOptions.storeAccountCookie;
  const oauthOptions = hostOAuthOptions(profile);
  const oneTapConfig =
    profile.oneTap !== undefined ? parseOneTapConfig(profile.oneTap) : undefined;
  const twoFactorConfig =
    profile.twoFactor !== undefined
      ? parseTwoFactorConfig(profile.twoFactor)
      : undefined;
  const organizationConfig =
    profile.organization !== undefined
      ? parseOrganizationConfig(profile.organization)
      : undefined;
  const adminConfig =
    profile.admin !== undefined ? parseAdminConfig(profile.admin) : undefined;
  const anonymousConfig =
    profile.anonymous !== undefined
      ? parseAnonymousConfig(profile.anonymous)
      : undefined;
  const usernameConfig =
    profile.username !== undefined
      ? parseUsernameConfig(profile.username)
      : undefined;
  const emailOtpConfig =
    profile.emailOtp !== undefined
      ? parseEmailOtpConfig(profile.emailOtp)
      : undefined;
  const phoneNumberConfig =
    profile.phoneNumber !== undefined
      ? parsePhoneNumberConfig(profile.phoneNumber)
      : undefined;
  const magicLinkConfig =
    profile.magicLink !== undefined
      ? parseMagicLinkConfig(profile.magicLink)
      : undefined;
  const multiSessionConfig =
    profile.multiSession !== undefined
      ? parseMultiSessionConfig(profile.multiSession)
      : undefined;
  const lastLoginMethodConfig =
    profile.lastLoginMethod !== undefined
      ? parseLastLoginMethodConfig(profile.lastLoginMethod)
      : undefined;
  const customSessionConfig =
    profile.customSession !== undefined
      ? parseCustomSessionConfig(profile.customSession)
      : undefined;
  const captchaConfig =
    profile.captcha !== undefined
      ? parseCaptchaConfig(profile.captcha)
      : undefined;
  const hibpConfig =
    profile.haveIBeenPwned !== undefined
      ? parseHaveIBeenPwnedConfig(profile.haveIBeenPwned)
      : undefined;
  const additionalFieldsEnabled = profileHasAdditionalFields(profile);
  const genericOAuthConfig =
    profile.genericOAuth !== undefined
      ? parseGenericOAuthConfig(profile.genericOAuth)
      : undefined;
  const oauthPopupConfig =
    profile.oauthPopup !== undefined
      ? parseOAuthPopupConfig(profile.oauthPopup)
      : undefined;
  const oauthProxyConfig =
    profile.oauthProxy !== undefined
      ? parseOAuthProxyConfig(profile.oauthProxy)
      : undefined;
  const bearerConfig =
    profile.bearer !== undefined ? parseBearerConfig(profile.bearer) : undefined;
  const oneTimeTokenConfig =
    profile.oneTimeToken !== undefined
      ? parseOneTimeTokenConfig(profile.oneTimeToken)
      : undefined;
  const expoConfig =
    profile.expo !== undefined ? parseExpoConfig(profile.expo) : undefined;
  const electronConfig =
    profile.electron !== undefined
      ? parseElectronConfig(profile.electron)
      : undefined;
  const stripeConfig =
    profile.stripe !== undefined ? parseStripeConfig(profile.stripe) : undefined;
  const i18nConfig =
    profile.i18n !== undefined ? parseI18nConfig(profile.i18n) : undefined;
  const openApiConfig =
    profile.openApi !== undefined
      ? parseOpenApiConfig(profile.openApi)
      : undefined;
  const apiKeyConfig =
    profile.apiKey !== undefined ? parseApiKeyConfig(profile.apiKey) : undefined;
  const jwtConfig =
    profile.jwt !== undefined ? parseJwtConfig(profile.jwt) : undefined;
  const passkeyConfig =
    profile.passkey !== undefined
      ? parsePasskeyConfig(profile.passkey)
      : undefined;
  const siweConfig =
    profile.siwe !== undefined ? parseSiweConfig(profile.siwe) : undefined;
  const deviceAuthorizationConfig =
    profile.deviceAuthorization !== undefined
      ? parseDeviceAuthorizationConfig(profile.deviceAuthorization)
      : undefined;
  const oauthProviderConfig =
    profile.oauthProvider !== undefined
      ? parseOAuthProviderConfig(profile.oauthProvider)
      : undefined;
  const mcpConfig =
    profile.mcp !== undefined ? parseMcpConfig(profile.mcp) : undefined;
  const cimdConfig =
    profile.cimd !== undefined ? parseCimdConfig(profile.cimd) : undefined;
  const ssoConfig =
    profile.sso !== undefined ? parseSsoConfig(profile.sso) : undefined;
  const scimConfig =
    profile.scim !== undefined ? parseScimConfig(profile.scim) : undefined;
  if ((mcpConfig !== undefined || cimdConfig !== undefined) && oauthProviderConfig === undefined) {
    throw new Error("Blood host mcp/cimd requires oauthProvider configuration");
  }
  const oauthPopupEnabled =
    oauthPopupConfig !== undefined && oauthPopupConfig.enabled !== false;
  const oauthProxyEnabled =
    oauthProxyConfig !== undefined && oauthProxyConfig.enabled !== false;
  const plugins = (profile.options as { plugins?: unknown }).plugins;
  if (Array.isArray(plugins) && plugins.length > 0) {
    throw new Error("Blood host does not support profile plugins");
  }
  const effects = profile.effects;
  const hookFixtures = effects?.hooks ?? [];
  const allowedHooks = new Set([
    "verification.create.before",
    "verification.create.after",
    "verification.delete.before",
    "verification.delete.after",
    "verification.update.before",
    "verification.update.after",
    "emailVerification.before",
    "emailVerification.after",
    "onPasswordReset",
    "user.create.after",
    "user.delete.before",
    "user.delete.after",
  ]);
  for (const hook of hookFixtures) {
    if (!allowedHooks.has(hook.hook)) {
      throw new Error("Blood host does not support profile effects");
    }
  }
  const delivery = profile.delivery !== undefined
    ? parseDeliveryConfig(profile.delivery)
    : undefined;
  validateProfileDeliveryConsistency({
    delivery,
    effects: profile.effects,
  });
  validateOrganizationDeliveryConsistency({
    organization: organizationConfig,
    delivery,
  });
  if (twoFactorConfig?.otp?.sendOTP) {
    const send = twoFactorConfig.otp.sendOTP;
    if (delivery === undefined) {
      throw new Error(
        "Blood host requires a delivery configuration for two-factor OTP delivery",
      );
    }
    const template = delivery.templates.find(
      (entry) => entry.name === send.template,
    );
    if (!template) {
      throw new Error(
        `Blood host two-factor OTP template ${send.template} is not configured`,
      );
    }
    if (template.channel !== send.channel) {
      throw new Error(
        `Blood host two-factor OTP channel does not match template ${send.template}`,
      );
    }
  }
  for (const [label, send, channel] of [
    [
      "emailOtp.sendVerificationOTP",
      emailOtpConfig?.sendVerificationOTP,
      "email",
    ],
    ["phoneNumber.sendOTP", phoneNumberConfig?.sendOTP, "sms"],
    [
      "phoneNumber.sendPasswordResetOTP",
      phoneNumberConfig?.sendPasswordResetOTP,
      "sms",
    ],
    ["magicLink.sendMagicLink", magicLinkConfig?.sendMagicLink, "email"],
  ] as const) {
    if (!send) continue;
    if (delivery === undefined) {
      throw new Error(
        `Blood host requires a delivery configuration for ${label}`,
      );
    }
    const template = delivery.templates.find(
      (entry) => entry.name === send.template,
    );
    if (!template) {
      throw new Error(
        `Blood host ${label} template ${send.template} is not configured`,
      );
    }
    if (template.channel !== channel) {
      throw new Error(
        `Blood host ${label} channel does not match template ${send.template}`,
      );
    }
  }
  const deliveryFixtures: HostDeliveryFixture[] = [];
  const verificationFixtures: ProfileDeliveryFixture[] = [];
  const confirmationFixtures: ProfileDeliveryFixture[] = [];
  const resetFixtures: ProfileDeliveryFixture[] = [];
  const deleteFixtures: ProfileDeliveryFixture[] = [];
  for (const fixture of effects?.deliveries ?? []) {
    if (fixture.delivery === "delivery") {
      deliveryFixtures.push({
        name: fixture.name,
        channel: fixture.channel,
        template: fixture.template,
      });
    } else if (fixture.delivery === "emailVerification") {
      verificationFixtures.push(fixture);
    } else if (fixture.delivery === "changeEmailConfirmation") {
      confirmationFixtures.push(fixture);
    } else if (fixture.delivery === "resetPassword") {
      resetFixtures.push(fixture);
    } else if (fixture.delivery === "deleteAccountVerification") {
      deleteFixtures.push(fixture);
    } else {
      throw new Error("Blood host does not support profile effects");
    }
  }
  if (
    (verificationFixtures.length > 0 ||
      confirmationFixtures.length > 0 ||
      resetFixtures.length > 0 ||
      deleteFixtures.length > 0) &&
    delivery === undefined
  ) {
    throw new Error(
      "Blood host requires a delivery configuration for email delivery fixtures",
    );
  }
  const emailPassword = hostEmailPasswordOptions(
    profile,
    resetFixtures,
    hookFixtures,
  );
  const emailAndPassword = emailPassword.enabled;
  if (
    emailPassword.sendResetPassword &&
    delivery !== undefined &&
    !delivery.templates.some(
      (template) =>
        template.name === emailPassword.resetPasswordTemplate &&
        template.channel === "email",
    )
  ) {
    throw new Error(
      `Blood host reset password template ${emailPassword.resetPasswordTemplate} is not configured`,
    );
  }
  const emailVerification = hostEmailVerificationOptions(
    profile,
    verificationFixtures,
    hookFixtures,
  );
  if (
    emailOtpConfig?.overrideDefaultEmailVerification &&
    emailOtpConfig.sendVerificationOTP !== undefined
  ) {
    emailVerification.enabled = true;
    emailVerification.sendVerificationEmail = true;
    emailVerification.template = emailOtpConfig.sendVerificationOTP.template;
  }
  if (
    emailVerification.sendVerificationEmail &&
    delivery !== undefined &&
    !delivery.templates.some(
      (template) =>
        template.name === emailVerification.template &&
        template.channel === "email",
    )
  ) {
    throw new Error(
      `Blood host email verification template ${emailVerification.template} is not configured`,
    );
  }
  const changeEmail = hostChangeEmailOptions(profile, confirmationFixtures);
  if (
    changeEmail.sendConfirmation &&
    delivery !== undefined &&
    !delivery.templates.some(
      (template) =>
        template.name === changeEmail.template && template.channel === "email",
    )
  ) {
    throw new Error(
      `Blood host change email confirmation template ${changeEmail.template} is not configured`,
    );
  }
  const userDelete = hostUserDeleteOptions(
    profile,
    deleteFixtures,
    hookFixtures,
  );
  if (
    userDelete.sendVerification &&
    delivery !== undefined &&
    !delivery.templates.some(
      (template) =>
        template.name === userDelete.template && template.channel === "email",
    )
  ) {
    throw new Error(
      `Blood host delete verification template ${userDelete.template} is not configured`,
    );
  }
  const standalone = !includeProbeFixtures;
  const emailPasswordOut = standalone
    ? {
        ...emailPassword,
        resetPasswordEffects: [] as string[],
        onPasswordResetEffects: [] as string[],
      }
    : emailPassword;
  const emailVerificationOut = standalone
    ? {
        ...emailVerification,
        effects: [] as string[],
        beforeEffects: [] as string[],
        afterEffects: [] as string[],
      }
    : emailVerification;
  const changeEmailOut = standalone
    ? { ...changeEmail, effects: [] as string[] }
    : changeEmail;
  const userDeleteOut = standalone
    ? {
        ...userDelete,
        effects: [] as string[],
        beforeHooks: [] as Array<{ name: string; vetoValue?: string }>,
        afterHooks: [] as Array<{ name: string; vetoValue?: string }>,
      }
    : userDelete;
  const deliveryFixturesOut = standalone ? [] : deliveryFixtures;
  const onApiError = hostOnApiErrorOptions(profile);
  const policy = hostPolicyOptions(profile);
  const mappings = hostModelMappings(profile);
  if (
    stripeConfig !== undefined &&
    stripeConfig.subscription?.enabled === true &&
    stripeConfig.schema?.subscription !== undefined
  ) {
    const subSchema = stripeConfig.schema.subscription;
    const subFields: Array<{ canonical: string; column: string }> = [];
    if (subSchema.fields) {
      for (const [canonical, column] of Object.entries(subSchema.fields)) {
        if (typeof column === "string" && column.length > 0) {
          subFields.push({ canonical, column });
        }
      }
    }
    mappings.push({
      model: "subscription",
      table: subSchema.modelName ?? "subscription",
      fields: subFields,
      additionalFields: [],
    });
  }
  const verification = hostVerificationOptions(profile);
  const idOptions = hostIdGeneration(profile);
  const verificationHookLines: string[] = [];
  const verificationHookPhase = (
    hook: string,
  ): string | null => {
    if (hook === "verification.create.before") return "create_before";
    if (hook === "verification.create.after") return "create_after";
    if (hook === "verification.delete.before") return "delete_before";
    if (hook === "verification.delete.after") return "delete_after";
    if (hook === "verification.update.before") return "update_before";
    if (hook === "verification.update.after") return "update_after";
    return null;
  };
  for (const hook of includeProbeFixtures ? hookFixtures : []) {
    const phase = verificationHookPhase(hook.hook);
    if (phase === null) continue;
    if (typeof hook.name !== "string" || hook.name.length === 0) {
      throw new Error("Blood host verification hook name must be non-empty");
    }
    verificationHookLines.push(
      "",
      `[[auth.verification_hooks.${phase}]]`,
      `name = ${tomlString(hook.name)}`,
    );
    if ("vetoValue" in hook && hook.vetoValue !== undefined) {
      if (
        typeof hook.vetoValue !== "string" ||
        hook.vetoValue.length === 0 ||
        hook.vetoValue.length > 512 ||
        /[\u0000-\u001f\u007f]/.test(hook.vetoValue)
      ) {
        throw new Error("Blood host verification hook vetoValue is invalid");
      }
      verificationHookLines.push(`veto_value = ${tomlString(hook.vetoValue)}`);
    }
    if ("data" in hook && hook.data !== undefined) {
      if (
        typeof hook.data !== "object" ||
        hook.data === null ||
        Array.isArray(hook.data)
      ) {
        throw new Error("Blood host verification hook data must be an object");
      }
      const dataJson = JSON.stringify(hook.data);
      if (dataJson.length > 65_536) {
        throw new Error("Blood host verification hook data is too large");
      }
      verificationHookLines.push(`data_json = ${tomlString(dataJson)}`);
    }
  }
  const identityAfterCreateHooks: string[] = [];
  for (const hook of includeProbeFixtures ? hookFixtures : []) {
    if (hook.hook !== "user.create.after") continue;
    if (typeof hook.name !== "string" || hook.name.length === 0) {
      throw new Error("Blood host identity hook name must be non-empty");
    }
    identityAfterCreateHooks.push(hook.name);
  }
  const ruleLines: string[] = [];
  for (const rule of policy.rateLimitRules) {
    ruleLines.push(
      "",
      "[[auth.rate_limit_rules]]",
      `pattern = ${JSON.stringify(rule.pattern)}`,
      `enabled = ${rule.enabled ? "true" : "false"}`,
      `window_seconds = ${rule.windowSeconds}`,
      `max_requests = ${rule.maxRequests}`,
    );
  }
  return [
    "[server]",
    'host = "127.0.0.1"',
    "port = 0",
    'ready_host = "127.0.0.1"',
    "ready_port = 0",
    "",
    "[server.pool]",
    "max_size = 4",
    "min_idle = 0",
    "acquire_timeout_ms = 5000",
    "connect_timeout_ms = 10000",
    "",
    "[auth]",
    'origin_env = "BETTER_AUTH_URL"',
    'secret_env = "BETTER_AUTH_SECRET"',
    'secrets_env = "BETTER_AUTH_SECRETS"',
    'database_url_env = "DATABASE_URL"',
    `base_path = ${JSON.stringify(profile.basePath)}`,
    `schema = ${JSON.stringify(profile.schema)}`,
    'authority = "postgres"',
    `id_generation = ${tomlString(idOptions.idGeneration)}`,
    `session_expires_in = ${sessionOptions.expiresIn}`,
    `session_update_age = ${sessionOptions.updateAge}`,
    `session_fresh_age = ${sessionOptions.freshAge}`,
    `session_defer_refresh = ${sessionOptions.deferSessionRefresh ? "true" : "false"}`,
    `session_disable_refresh = ${sessionOptions.disableSessionRefresh ? "true" : "false"}`,
    `session_store_in_database = ${sessionOptions.storeSessionInDatabase ? "true" : "false"}`,
    `session_preserve_in_database = ${sessionOptions.preserveSessionInDatabase ? "true" : "false"}`,
    "max_body_bytes = 1048576",
    "max_header_bytes = 8192",
    `rate_limit_enabled = ${policy.rateLimitEnabled ? "true" : "false"}`,
    `rate_limit_storage = ${JSON.stringify(policy.rateLimitStorage)}`,
    `rate_limit_window_seconds = ${policy.rateLimitWindow}`,
    `rate_limit_max_requests = ${policy.rateLimitMax}`,
    `trusted_origins = ${JSON.stringify(policy.trustedOrigins)}`,
    `trusted_proxies = ${JSON.stringify(policy.trustedProxies)}`,
    `trusted_proxy_headers = ${policy.trustedProxyHeaders ? "true" : "false"}`,
    `ip_address_headers = ${JSON.stringify(policy.ipAddressHeaders)}`,
    `ipv6_subnet = ${policy.ipv6Subnet}`,
    `disable_ip_tracking = ${policy.disableIpTracking ? "true" : "false"}`,
    `disable_origin_check = ${policy.disableOriginCheck ? "true" : "false"}`,
    ...(policy.disableCsrfCheckExplicit
      ? [`disable_csrf_check = ${policy.disableCsrfCheck ? "true" : "false"}`]
      : []),
    `app_name = ${tomlString(policy.appName)}`,
    `disabled_paths = ${JSON.stringify(policy.disabledPaths)}`,
    `skip_trailing_slashes = ${policy.skipTrailingSlashes ? "true" : "false"}`,
    `default_find_many_limit = ${policy.defaultFindManyLimit}`,
    `database_joins = ${policy.databaseJoins ? "true" : "false"}`,
    `cross_sub_domain_additional_cookies = ${JSON.stringify(policy.crossSubDomainAdditionalCookies)}`,
    `database_casing = ${tomlString(policy.databaseCasing)}`,
    `base_url_allowed_hosts = ${JSON.stringify(policy.baseUrlAllowedHosts)}`,
    `base_url_fallback = ${tomlString(policy.baseUrlFallback)}`,
    `base_url_protocol = ${tomlString(policy.baseUrlProtocol)}`,
    ...ruleLines,
    ...(profile.secondaryStorage !== undefined
      ? [
          "",
          "[auth.secondary_storage]",
          "enabled = true",
          `kind = ${tomlString(profile.secondaryStorage.kind)}`,
          'url_env = "REDIS_URL"',
          `key_prefix = ${tomlString(profile.secondaryStorage.keyPrefix ?? "better-auth:")}`,
        ]
      : []),
    ...(idOptions.generator
      ? [
          "",
          "[auth.id_generator]",
          `kind = ${tomlString(idOptions.generator.fixture)}`,
          `prefix = ${tomlString(idOptions.generator.prefix)}`,
          ...(idOptions.generator.fixture === "deterministic"
            ? [`start = ${idOptions.generator.start ?? 1}`]
            : []),
        ]
      : []),
    ...mappings.flatMap((mapping) => [
      "",
      "[[auth.models]]",
      `model = ${tomlString(mapping.model)}`,
      `table = ${tomlString(mapping.table)}`,
      ...mapping.fields.flatMap((field) => [
        "[[auth.models.fields]]",
        `canonical = ${tomlString(field.canonical)}`,
        `column = ${tomlString(field.column)}`,
      ]),
      ...mapping.additionalFields.flatMap((field) => [
        "[[auth.models.additional_fields]]",
        `name = ${tomlString(field.name)}`,
        `column = ${tomlString(field.column)}`,
        `type = ${tomlString(field.type)}`,
        `required = ${field.required ? "true" : "false"}`,
        `input = ${field.input ? "true" : "false"}`,
        `returned = ${field.returned ? "true" : "false"}`,
        `unique = ${field.unique ? "true" : "false"}`,
        `index = ${field.index ? "true" : "false"}`,
        `bigint = ${field.bigint ? "true" : "false"}`,
        ...(field.defaultJson !== undefined
          ? [`default_json = ${tomlString(field.defaultJson)}`]
          : []),
        ...(field.validatorKind !== undefined
          ? [`validator = ${tomlString(field.validatorKind)}`]
          : []),
        ...(field.transformKind !== undefined
          ? [`transform = ${tomlString(field.transformKind)}`]
          : []),
        ...(field.transformPrefix !== undefined
          ? [`transform_prefix = ${tomlString(field.transformPrefix)}`]
          : []),
      ]),
    ]),
    "",
    "[auth.features]",
    `email_and_password = ${emailAndPassword ? "true" : "false"}`,
    `email_verification = ${emailVerification.enabled ? "true" : "false"}`,
    `session_cache = ${sessionCache ? "true" : "false"}`,
    `two_factor = ${twoFactorConfig !== undefined ? "true" : "false"}`,
    `organization = ${organizationConfig !== undefined ? "true" : "false"}`,
    `admin = ${adminConfig !== undefined ? "true" : "false"}`,
    `anonymous = ${anonymousConfig !== undefined ? "true" : "false"}`,
    `username = ${usernameConfig !== undefined ? "true" : "false"}`,
    `email_otp = ${emailOtpConfig !== undefined ? "true" : "false"}`,
    `phone_number = ${phoneNumberConfig !== undefined ? "true" : "false"}`,
    `magic_link = ${magicLinkConfig !== undefined ? "true" : "false"}`,
    `additional_fields = ${additionalFieldsEnabled ? "true" : "false"}`,
    `multi_session = ${multiSessionConfig !== undefined ? "true" : "false"}`,
    `last_login_method = ${lastLoginMethodConfig !== undefined ? "true" : "false"}`,
    `custom_session = ${customSessionConfig !== undefined && customSessionConfig.enabled ? "true" : "false"}`,
    `captcha = ${captchaConfig !== undefined ? "true" : "false"}`,
    `haveibeenpwned = ${hibpConfig !== undefined && hibpConfig.enabled !== false ? "true" : "false"}`,
    `generic_oauth = ${genericOAuthConfig !== undefined ? "true" : "false"}`,
    `oauth_popup = ${oauthPopupEnabled ? "true" : "false"}`,
    `oauth_proxy = ${oauthProxyEnabled ? "true" : "false"}`,
    `expo = ${expoConfig !== undefined ? "true" : "false"}`,
    `electron = ${electronConfig !== undefined ? "true" : "false"}`,
    `stripe = ${stripeConfig !== undefined ? "true" : "false"}`,
    `i18n = ${i18nConfig !== undefined ? "true" : "false"}`,
    `open_api = ${openApiConfig !== undefined ? "true" : "false"}`,
    `bearer = ${bearerConfig !== undefined ? "true" : "false"}`,
    `one_time_token = ${oneTimeTokenConfig !== undefined ? "true" : "false"}`,
    `api_key = ${apiKeyConfig !== undefined ? "true" : "false"}`,
    `jwt = ${jwtConfig !== undefined ? "true" : "false"}`,
    `passkey = ${passkeyConfig !== undefined ? "true" : "false"}`,
    `siwe = ${siweConfig !== undefined ? "true" : "false"}`,
    `device_authorization = ${deviceAuthorizationConfig !== undefined ? "true" : "false"}`,
    `oauth_provider = ${oauthProviderConfig !== undefined ? "true" : "false"}`,
    `mcp = ${mcpConfig !== undefined ? "true" : "false"}`,
    `cimd = ${cimdConfig !== undefined ? "true" : "false"}`,
    `sso = ${ssoConfig !== undefined ? "true" : "false"}`,
    `scim = ${scimConfig !== undefined ? "true" : "false"}`,
    "",
    "[auth.session_cache]",
    `enabled = ${sessionOptions.cookieCacheEnabled ? "true" : "false"}`,
    `strategy = ${JSON.stringify(sessionOptions.cookieCacheStrategy)}`,
    `max_age = ${sessionOptions.cookieCacheMaxAge}`,
    `version = ${JSON.stringify(sessionOptions.cookieCacheVersion)}`,
    `refresh_cache = ${JSON.stringify(sessionOptions.cookieCacheRefresh)}`,
    ...(sessionOptions.cookieCacheRefresh === "custom" &&
    sessionOptions.cookieCacheRefreshUpdateAge !== null
      ? [`refresh_cache_update_age = ${sessionOptions.cookieCacheRefreshUpdateAge}`]
      : []),
    "",
    "[auth.account]",
    `store_account_cookie = ${storeAccountCookie ? "true" : "false"}`,
    `store_state_strategy = ${JSON.stringify(accountOptions.storeStateStrategy)}`,
    `skip_state_cookie_check = ${accountOptions.skipStateCookieCheck ? "true" : "false"}`,
    `update_account_on_sign_in = ${accountOptions.updateAccountOnSignIn ? "true" : "false"}`,
    `encrypt_oauth_tokens = ${accountOptions.encryptOAuthTokens ? "true" : "false"}`,
    "",
    "[auth.account.account_linking]",
    `enabled = ${accountOptions.accountLinking.enabled ? "true" : "false"}`,
    `disable_implicit_linking = ${accountOptions.accountLinking.disableImplicitLinking ? "true" : "false"}`,
    `require_local_email_verified = ${accountOptions.accountLinking.requireLocalEmailVerified ? "true" : "false"}`,
    `allow_different_emails = ${accountOptions.accountLinking.allowDifferentEmails ? "true" : "false"}`,
    `trusted_providers = ${JSON.stringify(accountOptions.accountLinking.trustedProviders)}`,
    `allow_unlinking_all = ${accountOptions.accountLinking.allowUnlinkingAll ? "true" : "false"}`,
    `update_user_info_on_link = ${accountOptions.accountLinking.updateUserInfoOnLink ? "true" : "false"}`,
    ...(oauthOptions !== null
      ? [
          "",
          "[auth.oauth]",
          `allow_private_ips = ${oauthOptions.allowPrivateIps ? "true" : "false"}`,
          ...(oauthOptions.trustRootsEnv !== undefined
            ? [`trust_roots_env = ${tomlString(oauthOptions.trustRootsEnv)}`]
            : []),
          ...(oauthOptions.serverContextJson !== undefined
            ? [`server_context_json = ${tomlString(oauthOptions.serverContextJson)}`]
            : []),
          ...(oauthOptions.github !== undefined
            ? [
                "",
                "[auth.oauth.github]",
                `client_id_env = ${tomlString(oauthOptions.github.clientIdEnv)}`,
                `client_secret_env = ${tomlString(oauthOptions.github.clientSecretEnv)}`,
                ...(oauthOptions.github.authorizationEndpointEnv !== undefined
                  ? [
                      `authorization_endpoint_env = ${tomlString(oauthOptions.github.authorizationEndpointEnv)}`,
                    ]
                  : []),
                ...(oauthOptions.github.tokenEndpointEnv !== undefined
                  ? [
                      `token_endpoint_env = ${tomlString(oauthOptions.github.tokenEndpointEnv)}`,
                    ]
                  : []),
                ...(oauthOptions.github.userEndpointEnv !== undefined
                  ? [
                      `user_endpoint_env = ${tomlString(oauthOptions.github.userEndpointEnv)}`,
                    ]
                  : []),
                ...(oauthOptions.github.emailsEndpointEnv !== undefined
                  ? [
                      `emails_endpoint_env = ${tomlString(oauthOptions.github.emailsEndpointEnv)}`,
                    ]
                  : []),
                `disable_default_scope = ${oauthOptions.github.disableDefaultScope ? "true" : "false"}`,
                `scope = ${JSON.stringify(oauthOptions.github.scope)}`,
                ...(oauthOptions.github.prompt !== undefined
                  ? [`prompt = ${tomlString(oauthOptions.github.prompt)}`]
                  : []),
                `disable_implicit_sign_up = ${oauthOptions.github.disableImplicitSignUp ? "true" : "false"}`,
                `disable_sign_up = ${oauthOptions.github.disableSignUp ? "true" : "false"}`,
                `require_email_verification = ${oauthOptions.github.requireEmailVerification ? "true" : "false"}`,
                `override_user_info_on_sign_in = ${oauthOptions.github.overrideUserInfoOnSignIn ? "true" : "false"}`,
                ...(oauthOptions.github.issuer !== undefined
                  ? [`issuer = ${tomlString(oauthOptions.github.issuer)}`]
                  : []),
                `requires_id_token_nonce = ${oauthOptions.github.requiresIdTokenNonce ? "true" : "false"}`,
                `timeout_ms = ${oauthOptions.github.timeoutMs}`,
                `max_response_bytes = ${oauthOptions.github.maxResponseBytes}`,
                ...oauthOptions.github.userFieldMappings.flatMap((mapping) => [
                  "",
                  "[[auth.oauth.github.user_field_mappings]]",
                  `source = ${tomlString(mapping.source)}`,
                  `target = ${tomlString(mapping.target)}`,
                ]),
                ...oauthOptions.github.accountFieldMappings.flatMap((mapping) => [
                  "",
                  "[[auth.oauth.github.account_field_mappings]]",
                  `source = ${tomlString(mapping.source)}`,
                  `target = ${tomlString(mapping.target)}`,
                ]),
              ]
            : []),
          ...(oauthOptions.providers !== undefined
            ? Object.entries(oauthOptions.providers).flatMap(([id, provider]) => {
                const lines: string[] = [
                  "",
                  `[auth.oauth.${id}]`,
                  ...(id === "tiktok"
                    ? []
                    : [`client_id_env = ${tomlString(provider.clientIdEnv!)}`]),
                  ...(provider.clientSecretEnv !== undefined
                    ? [`client_secret_env = ${tomlString(provider.clientSecretEnv)}`]
                    : []),
                  ...(provider.clientKeyEnv !== undefined
                    ? [`client_key_env = ${tomlString(provider.clientKeyEnv)}`]
                    : []),
                  ...(
                    [
                      ["authorizationEndpointEnv", "authorization_endpoint_env"],
                      ["tokenEndpointEnv", "token_endpoint_env"],
                      ["userEndpointEnv", "user_endpoint_env"],
                      ["emailsEndpointEnv", "emails_endpoint_env"],
                      ["jwksEndpointEnv", "jwks_endpoint_env"],
                      ["verifyEndpointEnv", "verify_endpoint_env"],
                      ["photoEndpointEnv", "photo_endpoint_env"],
                      ["debugTokenEndpointEnv", "debug_token_endpoint_env"],
                      ["refreshEndpointEnv", "refresh_endpoint_env"],
                    ] as const
                  ).flatMap(([key, tomlKey]) => {
                    const value = provider[key];
                    return value !== undefined
                      ? [`${tomlKey} = ${tomlString(value)}`]
                      : [];
                  }),
                  `disable_default_scope = ${provider.disableDefaultScope ? "true" : "false"}`,
                  `scope = ${JSON.stringify(provider.scope ?? [])}`,
                  ...(provider.prompt !== undefined
                    ? [`prompt = ${tomlString(provider.prompt)}`]
                    : []),
                  `disable_implicit_sign_up = ${provider.disableImplicitSignUp ? "true" : "false"}`,
                  `disable_sign_up = ${provider.disableSignUp ? "true" : "false"}`,
                  `require_email_verification = ${provider.requireEmailVerification ? "true" : "false"}`,
                  `override_user_info_on_sign_in = ${provider.overrideUserInfoOnSignIn ? "true" : "false"}`,
                  ...(provider.issuer !== undefined
                    ? [`issuer = ${tomlString(provider.issuer)}`]
                    : []),
                  ...(provider.endpointIssuer !== undefined
                    ? [`endpoint_issuer = ${tomlString(provider.endpointIssuer)}`]
                    : []),
                  `requires_id_token_nonce = ${provider.requiresIdTokenNonce ? "true" : "false"}`,
                  `disable_id_token_sign_in = ${provider.disableIdTokenSignIn ? "true" : "false"}`,
                  `timeout_ms = ${provider.timeoutMs ?? oauthOptions.timeoutMs ?? 5000}`,
                  `max_response_bytes = ${provider.maxResponseBytes ?? oauthOptions.maxResponseBytes ?? 65536}`,
                  ...(provider.appBundleIdentifier !== undefined
                    ? [`app_bundle_identifier = ${tomlString(provider.appBundleIdentifier)}`]
                    : []),
                  ...(provider.audience !== undefined
                    ? [`audience = ${JSON.stringify(provider.audience)}`]
                    : []),
                  ...(provider.hd !== undefined
                    ? [`hd = ${tomlString(provider.hd)}`]
                    : []),
                  ...(provider.accessType !== undefined
                    ? [`access_type = ${tomlString(provider.accessType)}`]
                    : []),
                  ...(provider.display !== undefined
                    ? [`display = ${tomlString(provider.display)}`]
                    : []),
                  ...(provider.includeGrantedScopes !== undefined
                    ? [`include_granted_scopes = ${provider.includeGrantedScopes ? "true" : "false"}`]
                    : []),
                  ...(provider.tenantId !== undefined
                    ? [`tenant_id = ${tomlString(provider.tenantId)}`]
                    : []),
                  ...(provider.authority !== undefined
                    ? [`authority = ${tomlString(provider.authority)}`]
                    : []),
                  ...(provider.domain !== undefined
                    ? [`domain = ${tomlString(provider.domain)}`]
                    : []),
                  ...(provider.region !== undefined
                    ? [`region = ${tomlString(provider.region)}`]
                    : []),
                  ...(provider.userPoolId !== undefined
                    ? [`user_pool_id = ${tomlString(provider.userPoolId)}`]
                    : []),
                  ...(provider.requireClientSecret !== undefined
                    ? [`require_client_secret = ${provider.requireClientSecret ? "true" : "false"}`]
                    : []),
                  ...(provider.identityProvider !== undefined
                    ? [`identity_provider = ${tomlString(provider.identityProvider)}`]
                    : []),
                  ...(provider.fields !== undefined
                    ? [`fields = ${JSON.stringify(provider.fields)}`]
                    : []),
                  ...(provider.configId !== undefined
                    ? [`config_id = ${tomlString(provider.configId)}`]
                    : []),
                  ...(provider.duration !== undefined
                    ? [`duration = ${tomlString(provider.duration)}`]
                    : []),
                  ...(provider.claims !== undefined
                    ? [`claims = ${JSON.stringify(provider.claims)}`]
                    : []),
                  ...(provider.permissions !== undefined
                    ? [`permissions = ${tomlString(String(provider.permissions))}`]
                    : []),
                  ...(provider.scheme !== undefined
                    ? [`scheme = ${tomlString(provider.scheme)}`]
                    : []),
                  ...(provider.lang !== undefined
                    ? [`lang = ${tomlString(provider.lang)}`]
                    : []),
                  ...(provider.platformType !== undefined
                    ? [`platform_type = ${tomlString(provider.platformType)}`]
                    : []),
                  ...(provider.environment !== undefined
                    ? [`environment = ${tomlString(provider.environment)}`]
                    : []),
                  ...(provider.loginUrl !== undefined
                    ? [`login_url = ${tomlString(provider.loginUrl)}`]
                    : []),
                  ...(provider.pkce !== undefined
                    ? [`pkce = ${provider.pkce ? "true" : "false"}`]
                    : []),
                  ...(provider.disableProfilePhoto !== undefined
                    ? [`disable_profile_photo = ${provider.disableProfilePhoto ? "true" : "false"}`]
                    : []),
                  ...(provider.profilePhotoSize !== undefined
                    ? [`profile_photo_size = ${provider.profilePhotoSize}`]
                    : []),
                  ...(provider.tokenEndpointAuth !== undefined
                    ? [`token_endpoint_auth = ${tomlString(provider.tokenEndpointAuth)}`]
                    : []),
                  ...(provider.userFieldMappings ?? []).flatMap((mapping) => [
                    "",
                    `[[auth.oauth.${id}.user_field_mappings]]`,
                    `source = ${tomlString(mapping.source)}`,
                    `target = ${tomlString(mapping.target)}`,
                  ]),
                  ...(provider.accountFieldMappings ?? []).flatMap((mapping) => [
                    "",
                    `[[auth.oauth.${id}.account_field_mappings]]`,
                    `source = ${tomlString(mapping.source)}`,
                    `target = ${tomlString(mapping.target)}`,
                  ]),
                ];
                return lines;
              })
            : []),
        ]
      : []),
    ...(genericOAuthConfig !== undefined
      ? [
          "",
          "[auth.generic_oauth]",
          "enabled = true",
          ...genericOAuthConfig.providers.flatMap((provider) => {
            const lines: string[] = [
              "",
              "[[auth.generic_oauth.providers]]",
              `provider_id = ${tomlString(provider.providerId)}`,
            ];
            if (provider.preset !== undefined) {
              lines.push(`preset = ${tomlString(provider.preset)}`);
            }
            if (provider.name !== undefined) {
              lines.push(`name = ${tomlString(provider.name)}`);
            }
            if (provider.domain !== undefined) {
              lines.push(`domain = ${tomlString(provider.domain)}`);
            }
            if (provider.issuer !== undefined) {
              lines.push(`issuer = ${tomlString(provider.issuer)}`);
            }
            if (provider.tenantId !== undefined) {
              lines.push(`tenant_id = ${tomlString(provider.tenantId)}`);
            }
            lines.push(`client_id_env = ${tomlString(provider.clientIdEnv)}`);
            if (provider.clientSecretEnv !== undefined) {
              lines.push(`client_secret_env = ${tomlString(provider.clientSecretEnv)}`);
            }
            for (const [key, tomlKey] of [
              ["discoveryUrlEnv", "discovery_url_env"],
              ["authorizationUrlEnv", "authorization_url_env"],
              ["tokenUrlEnv", "token_url_env"],
              ["userInfoUrlEnv", "user_info_url_env"],
              ["endSessionEndpointEnv", "end_session_endpoint_env"],
            ] as const) {
              const value = provider[key];
              if (value !== undefined) {
                lines.push(`${tomlKey} = ${tomlString(value)}`);
              }
            }
            if (provider.postLogoutRedirectURI !== undefined) {
              lines.push(`post_logout_redirect_uri = ${tomlString(provider.postLogoutRedirectURI)}`);
            }
            for (const [key, tomlKey] of [
              ["disableProviderLogout", "disable_provider_logout"],
              ["requireIdTokenVerification", "require_id_token_verification"],
              ["disableImplicitSignUp", "disable_implicit_sign_up"],
              ["disableSignUp", "disable_sign_up"],
              ["overrideUserInfo", "override_user_info"],
              ["requireEmailVerification", "require_email_verification"],
              ["allowIdpInitiated", "allow_idp_initiated"],
              ["disableIdTokenNonceBinding", "disable_id_token_nonce_binding"],
              ["pkce", "pkce"],
            ] as const) {
              const value = provider[key];
              if (value !== undefined) {
                lines.push(`${tomlKey} = ${value ? "true" : "false"}`);
              }
            }
            if (provider.scopes !== undefined) {
              lines.push(`scope = ${JSON.stringify(provider.scopes)}`);
            }
            if (provider.redirectURI !== undefined) {
              lines.push(`redirect_uri = ${tomlString(provider.redirectURI)}`);
            }
            if (provider.responseType !== undefined) {
              lines.push(`response_type = ${tomlString(provider.responseType)}`);
            }
            if (provider.responseMode !== undefined) {
              lines.push(`response_mode = ${tomlString(provider.responseMode)}`);
            }
            if (provider.prompt !== undefined) {
              lines.push(`prompt = ${tomlString(provider.prompt)}`);
            }
            if (provider.accessType !== undefined) {
              lines.push(`access_type = ${tomlString(provider.accessType)}`);
            }
            if (provider.accessTokenExpiresIn !== undefined) {
              lines.push(`access_token_expires_in = ${provider.accessTokenExpiresIn}`);
            }
            if (provider.authentication !== undefined) {
              lines.push(`authentication = ${tomlString(provider.authentication)}`);
            }
            if (provider.tokenEndpointAuth !== undefined) {
              lines.push(`token_endpoint_auth = ${tomlString(provider.tokenEndpointAuth)}`);
            }
            if (provider.clientAssertion !== undefined) {
              if (provider.clientAssertion.kind === "static") {
                lines.push(`client_assertion_static = ${tomlString(provider.clientAssertion.assertion)}`);
              } else {
                lines.push(
                  `client_assertion_private_key_jwk_env = ${tomlString(provider.clientAssertion.privateKeyJwkEnv)}`,
                );
                if (provider.clientAssertion.kid !== undefined) {
                  lines.push(`client_assertion_kid = ${tomlString(provider.clientAssertion.kid)}`);
                }
              }
            }
            if (provider.accountSubject !== undefined) {
              lines.push(`account_subject_source = ${tomlString(provider.accountSubject.source)}`);
              if (provider.accountSubject.field !== undefined) {
                lines.push(`account_subject_field = ${tomlString(provider.accountSubject.field)}`);
              }
              if (
                includeProbeFixtures &&
                provider.accountSubject.effect !== undefined
              ) {
                lines.push(
                  `account_subject_effect = ${tomlString(provider.accountSubject.effect)}`,
                );
              }
            }
            lines.push(`timeout_ms = ${oauthOptions?.timeoutMs ?? 5000}`);
            lines.push(`max_response_bytes = ${oauthOptions?.maxResponseBytes ?? 65536}`);
            for (const [key, tomlKey] of [
              ["discoveryHeaders", "discovery_headers"],
              ["authorizationHeaders", "authorization_headers"],
              ["authorizationUrlParams", "authorization_url_params"],
              ["tokenUrlParams", "token_url_params"],
            ] as const) {
              const map = provider[key];
              if (map !== undefined && Object.keys(map).length > 0) {
                lines.push("", `[auth.generic_oauth.providers.${tomlKey}]`);
                for (const [entryKey, entryValue] of Object.entries(map)) {
                  lines.push(`${tomlString(entryKey)} = ${tomlString(entryValue)}`);
                }
              }
            }
            if (provider.refreshTokenParams !== undefined) {
              if ("kind" in provider.refreshTokenParams) {
                if (includeProbeFixtures) {
                  const fixture = provider.refreshTokenParams;
                  lines.push("", "[auth.generic_oauth.providers.refresh_token_params_fixture]");
                  lines.push(`kind = ${tomlString(fixture.kind)}`);
                  if (fixture.header !== undefined) {
                    lines.push(`header = ${tomlString(fixture.header)}`);
                  }
                  if (fixture.prefix !== undefined) {
                    lines.push(`prefix = ${tomlString(fixture.prefix)}`);
                  }
                  if (fixture.param !== undefined) {
                    lines.push(`param = ${tomlString(fixture.param)}`);
                  }
                  if (fixture.effect !== undefined) {
                    lines.push(`effect = ${tomlString(fixture.effect)}`);
                  }
                  if (fixture.params !== undefined && Object.keys(fixture.params).length > 0) {
                    lines.push("", "[auth.generic_oauth.providers.refresh_token_params_fixture.params]");
                    for (const [entryKey, entryValue] of Object.entries(fixture.params)) {
                      lines.push(`${tomlString(entryKey)} = ${tomlString(entryValue)}`);
                    }
                  }
                }
              } else if (Object.keys(provider.refreshTokenParams).length > 0) {
                lines.push("", "[auth.generic_oauth.providers.refresh_token_params]");
                for (const [entryKey, entryValue] of Object.entries(provider.refreshTokenParams)) {
                  lines.push(`${tomlString(entryKey)} = ${tomlString(entryValue)}`);
                }
              }
            }
            if (includeProbeFixtures && provider.getToken !== undefined) {
              const fixture = provider.getToken;
              lines.push("", "[auth.generic_oauth.providers.get_token]");
              if (fixture.accessToken !== undefined) {
                lines.push(`access_token = ${tomlString(fixture.accessToken)}`);
              }
              if (fixture.refreshToken !== undefined) {
                lines.push(`refresh_token = ${tomlString(fixture.refreshToken)}`);
              }
              if (fixture.idToken !== undefined) {
                lines.push(`id_token = ${tomlString(fixture.idToken)}`);
              }
              if (fixture.tokenType !== undefined) {
                lines.push(`token_type = ${tomlString(fixture.tokenType)}`);
              }
              if (fixture.expiresIn !== undefined) {
                lines.push(`expires_in = ${fixture.expiresIn}`);
              }
              if (fixture.scopes !== undefined) {
                lines.push(`scope = ${JSON.stringify(fixture.scopes)}`);
              }
              if (fixture.fail !== undefined) {
                lines.push(`fail = ${fixture.fail ? "true" : "false"}`);
              }
              if (fixture.effect !== undefined) {
                lines.push(`effect = ${tomlString(fixture.effect)}`);
              }
            }
            if (includeProbeFixtures && provider.getUserInfo !== undefined) {
              const fixture = provider.getUserInfo;
              lines.push("", "[auth.generic_oauth.providers.get_user_info]");
              lines.push(`profile_json = ${tomlString(JSON.stringify(fixture.profile))}`);
              if (fixture.nullResult !== undefined) {
                lines.push(`null_result = ${fixture.nullResult ? "true" : "false"}`);
              }
              if (fixture.effect !== undefined) {
                lines.push(`effect = ${tomlString(fixture.effect)}`);
              }
            }
            if (includeProbeFixtures && provider.mapProfileToUser !== undefined) {
              const fixture = provider.mapProfileToUser;
              lines.push("", "[auth.generic_oauth.providers.map_profile_to_user]");
              if (fixture.name !== undefined) {
                lines.push(`name = ${tomlString(fixture.name)}`);
              }
              if (fixture.email !== undefined) {
                lines.push(`email = ${tomlString(fixture.email)}`);
              }
              if (fixture.image !== undefined) {
                lines.push(`image = ${tomlString(fixture.image)}`);
              }
              if (fixture.emailVerified !== undefined) {
                lines.push(`email_verified = ${fixture.emailVerified ? "true" : "false"}`);
              }
              if (fixture.fields !== undefined) {
                lines.push(`fields_json = ${tomlString(JSON.stringify(fixture.fields))}`);
              }
              if (fixture.effect !== undefined) {
                lines.push(`effect = ${tomlString(fixture.effect)}`);
              }
            }
            return lines;
          }),
        ]
      : []),
    ...(oneTapConfig !== undefined
      ? [
          "",
          "[auth.one_tap]",
          "enabled = true",
          ...(oneTapConfig.clientId !== undefined
            ? [`client_id = ${tomlString(oneTapConfig.clientId)}`]
            : []),
          `disable_sign_up = ${oneTapConfig.disableSignUp ? "true" : "false"}`,
        ]
      : []),
    ...(oauthPopupEnabled
      ? ["", "[auth.oauth_popup]", "enabled = true"]
      : []),
    ...(expoConfig !== undefined
      ? [
          "",
          "[auth.expo]",
          "enabled = true",
          `disable_origin_override = ${expoConfig.disableOriginOverride ? "true" : "false"}`,
        ]
      : []),
    ...(electronConfig !== undefined
      ? [
          "",
          "[auth.electron]",
          "enabled = true",
          `code_expires_in = ${electronConfig.codeExpiresIn ?? 300}`,
          `redirect_cookie_expires_in = ${electronConfig.redirectCookieExpiresIn ?? 120}`,
          `cookie_prefix = ${tomlString(electronConfig.cookiePrefix ?? "better-auth")}`,
          `client_id = ${tomlString(electronConfig.clientID ?? "electron")}`,
        ]
      : []),
    ...(i18nConfig !== undefined
      ? [
          "",
          "[auth.i18n]",
          "enabled = true",
          ...(i18nConfig.defaultLocale !== undefined
            ? [`default_locale = ${tomlString(i18nConfig.defaultLocale)}`]
            : []),
          ...(i18nConfig.detection !== undefined
            ? [`detection = [${i18nConfig.detection.map((s) => tomlString(s)).join(", ")}]`]
            : []),
          ...(i18nConfig.localeCookie !== undefined
            ? [`locale_cookie = ${tomlString(i18nConfig.localeCookie)}`]
            : []),
          ...(i18nConfig.userLocaleField !== undefined
            ? [`user_locale_field = ${tomlString(i18nConfig.userLocaleField)}`]
            : []),
          ...(i18nConfig.callback !== undefined
            ? [
                `callback_kind = ${tomlString(i18nConfig.callback.kind)}`,
                ...(i18nConfig.callback.kind === "header" ||
                i18nConfig.callback.kind === "query"
                  ? [`callback_name = ${tomlString(i18nConfig.callback.name)}`]
                  : []),
                ...(i18nConfig.callback.kind === "fixed"
                  ? [`callback_locale = ${tomlString(i18nConfig.callback.locale)}`]
                  : []),
              ]
            : []),
          ...Object.entries(i18nConfig.translations).flatMap(
            ([locale, dict]) => [
              "",
              `[auth.i18n.translations.${tomlString(locale)}]`,
              ...Object.entries(dict).map(
                ([code, message]) =>
                  `${tomlString(code)} = ${tomlString(message)}`,
              ),
            ],
          ),
        ]
      : []),
    ...(openApiConfig !== undefined
      ? [
          "",
          "[auth.open_api]",
          "enabled = true",
          ...(openApiConfig.path !== undefined
            ? [`path = ${tomlString(openApiConfig.path)}`]
            : []),
          `disable_default_reference = ${openApiConfig.disableDefaultReference ? "true" : "false"}`,
          ...(openApiConfig.theme !== undefined
            ? [`theme = ${tomlString(openApiConfig.theme)}`]
            : []),
          ...(openApiConfig.nonce !== undefined
            ? [`nonce = ${tomlString(openApiConfig.nonce)}`]
            : []),
        ]
      : []),
    ...(stripeConfig !== undefined
      ? [
          "",
          "[auth.stripe]",
          "enabled = true",
          `api_key_env = ${tomlString(stripeConfig.apiKeyEnv)}`,
          `webhook_secret_env = ${tomlString(stripeConfig.webhookSecretEnv)}`,
          ...(stripeConfig.apiBaseUrlEnv !== undefined
            ? [`api_base_url_env = ${tomlString(stripeConfig.apiBaseUrlEnv)}`]
            : []),
          ...(stripeConfig.trustRootsEnv !== undefined
            ? [`trust_roots_env = ${tomlString(stripeConfig.trustRootsEnv)}`]
            : []),
          `allow_private_ips = ${stripeConfig.allowPrivateIps ? "true" : "false"}`,
          `webhook_tolerance_seconds = ${stripeConfig.webhookToleranceSeconds ?? 300}`,
          `create_customer_on_sign_up = ${stripeConfig.createCustomerOnSignUp ? "true" : "false"}`,
          `organization_enabled = ${stripeConfig.organization?.enabled ? "true" : "false"}`,
          `subscription_enabled = ${stripeConfig.subscription?.enabled ? "true" : "false"}`,
          `require_email_verification = ${stripeConfig.subscription?.requireEmailVerification ? "true" : "false"}`,
          `authorize_reference_mode = ${tomlString(stripeConfig.subscription?.authorizeReferenceMode ?? "none")}`,
          ...(stripeConfig.schema?.subscription?.modelName !== undefined
            ? [`subscription_table = ${tomlString(stripeConfig.schema.subscription.modelName)}`]
            : []),
          ...(stripeConfig.schema?.user?.fields?.stripeCustomerId !== undefined
            ? [`user_customer_id_column = ${tomlString(stripeConfig.schema.user.fields.stripeCustomerId)}`]
            : []),
          ...(stripeConfig.schema?.organization?.fields?.stripeCustomerId !== undefined
            ? [`organization_customer_id_column = ${tomlString(stripeConfig.schema.organization.fields.stripeCustomerId)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.onCustomerCreateEffects?.length
            ? [`on_customer_create_effects = ${JSON.stringify(stripeConfig.onCustomerCreateEffects)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.organization?.onCustomerCreateEffects?.length
            ? [`on_org_customer_create_effects = ${JSON.stringify(stripeConfig.organization.onCustomerCreateEffects)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.onEventEffects?.length
            ? [`on_event_effects = ${JSON.stringify(stripeConfig.onEventEffects)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.subscription?.onSubscriptionCompleteEffects?.length
            ? [`on_subscription_complete_effects = ${JSON.stringify(stripeConfig.subscription.onSubscriptionCompleteEffects)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.subscription?.onSubscriptionCreatedEffects?.length
            ? [`on_subscription_created_effects = ${JSON.stringify(stripeConfig.subscription.onSubscriptionCreatedEffects)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.subscription?.onSubscriptionUpdateEffects?.length
            ? [`on_subscription_update_effects = ${JSON.stringify(stripeConfig.subscription.onSubscriptionUpdateEffects)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.subscription?.onSubscriptionCancelEffects?.length
            ? [`on_subscription_cancel_effects = ${JSON.stringify(stripeConfig.subscription.onSubscriptionCancelEffects)}`]
            : []),
          ...(includeProbeFixtures && stripeConfig.subscription?.onSubscriptionDeletedEffects?.length
            ? [`on_subscription_deleted_effects = ${JSON.stringify(stripeConfig.subscription.onSubscriptionDeletedEffects)}`]
            : []),
          ...(stripeConfig.subscription?.enabled
            ? (stripeConfig.subscription.plans ?? []).flatMap((plan) => [
                "",
                "[[auth.stripe.plans]]",
                `name = ${tomlString(plan.name)}`,
                ...(plan.priceId !== undefined
                  ? [`price_id = ${tomlString(plan.priceId)}`]
                  : []),
                ...(plan.lookupKey !== undefined
                  ? [`lookup_key = ${tomlString(plan.lookupKey)}`]
                  : []),
                ...(plan.annualDiscountPriceId !== undefined
                  ? [`annual_discount_price_id = ${tomlString(plan.annualDiscountPriceId)}`]
                  : []),
                ...(plan.annualDiscountLookupKey !== undefined
                  ? [`annual_discount_lookup_key = ${tomlString(plan.annualDiscountLookupKey)}`]
                  : []),
                ...(plan.limits !== undefined
                  ? [`limits_json = ${tomlString(JSON.stringify(plan.limits))}`]
                  : []),
                ...(plan.group !== undefined
                  ? [`group = ${tomlString(plan.group)}`]
                  : []),
                ...(plan.seatPriceId !== undefined
                  ? [`seat_price_id = ${tomlString(plan.seatPriceId)}`]
                  : []),
                ...(plan.prorationBehavior !== undefined
                  ? [`proration_behavior = ${tomlString(plan.prorationBehavior)}`]
                  : []),
                ...(plan.freeTrial?.days !== undefined
                  ? [`free_trial_days = ${plan.freeTrial.days}`]
                  : []),
                ...(includeProbeFixtures && plan.freeTrial?.onTrialStartEffects?.length
                  ? [`on_trial_start_effects = ${JSON.stringify(plan.freeTrial.onTrialStartEffects)}`]
                  : []),
                ...(includeProbeFixtures && plan.freeTrial?.onTrialEndEffects?.length
                  ? [`on_trial_end_effects = ${JSON.stringify(plan.freeTrial.onTrialEndEffects)}`]
                  : []),
                ...(includeProbeFixtures && plan.freeTrial?.onTrialExpiredEffects?.length
                  ? [`on_trial_expired_effects = ${JSON.stringify(plan.freeTrial.onTrialExpiredEffects)}`]
                  : []),
                ...(plan.lineItems ?? []).flatMap((li) => [
                  "[[auth.stripe.plans.line_items]]",
                  `price = ${tomlString(li.price)}`,
                  ...(li.quantity !== undefined ? [`quantity = ${li.quantity}`] : []),
                ]),
              ])
            : []),
        ]
      : []),
    ...(bearerConfig !== undefined
      ? [
          "",
          "[auth.bearer]",
          "enabled = true",
          `require_signature = ${bearerConfig.requireSignature ? "true" : "false"}`,
        ]
      : []),
    ...(oneTimeTokenConfig !== undefined
      ? [
          "",
          "[auth.one_time_token]",
          "enabled = true",
          `expires_in_minutes = ${oneTimeTokenConfig.expiresIn ?? 3}`,
          `disable_client_request = ${oneTimeTokenConfig.disableClientRequest ? "true" : "false"}`,
          `disable_set_session_cookie = ${oneTimeTokenConfig.disableSetSessionCookie ? "true" : "false"}`,
          `store_token = ${tomlString(oneTimeTokenConfig.storeToken ?? "plain")}`,
          `generate_kind = ${tomlString(oneTimeTokenConfig.generateToken?.kind ?? "default")}`,
          `generate_value = ${tomlString(oneTimeTokenConfig.generateToken?.value ?? "")}`,
          `set_ott_header_on_new_session = ${oneTimeTokenConfig.setOttHeaderOnNewSession ? "true" : "false"}`,
        ]
      : []),
    ...(apiKeyConfig !== undefined
      ? [
          "",
          "[auth.api_key]",
          "enabled = true",
          ...(apiKeyConfig.configurations !== undefined
            ? apiKeyConfig.configurations.length === 0
              ? (() => {
                  throw new TypeError(
                    "apiKey.configurations must be a non-empty array",
                  );
                })()
              : apiKeyConfig.configurations.flatMap((configuration) => [
                  "",
                  "[[auth.api_key.configs]]",
                  ...apiKeyConfigTomlLines(configuration),
                ])
            : apiKeyConfigTomlLines(apiKeyConfig)),
        ]
      : []),
    ...(jwtConfig !== undefined
      ? (() => {
          const keyPairConfig = jwtConfig.jwks?.keyPairConfig;
          const keyPairAlg = keyPairConfig?.alg ?? "EdDSA";
          const lines: string[] = [
            "",
            "[auth.jwt]",
            "enabled = true",
            `session_cookie_cache = ${jwtConfig.sessionCookieCache ? "true" : "false"}`,
            `disable_setting_jwt_header = ${jwtConfig.disableSettingJwtHeader ? "true" : "false"}`,
            `key_pair_alg = ${tomlString(keyPairAlg)}`,
            `key_pair_alg_explicit = ${keyPairConfig !== undefined ? "true" : "false"}`,
          ];
          if (keyPairConfig?.crv !== undefined) {
            lines.push(`key_pair_crv = ${tomlString(keyPairConfig.crv)}`);
          }
          if (keyPairConfig?.modulusLength !== undefined) {
            lines.push(`key_pair_modulus_length = ${keyPairConfig.modulusLength}`);
          }
          lines.push(
            `disable_private_key_encryption = ${jwtConfig.jwks?.disablePrivateKeyEncryption ? "true" : "false"}`,
            `jwks_path = ${tomlString(jwtConfig.jwks?.jwksPath ?? "/jwks")}`,
            `subject_source = ${tomlString(jwtConfig.jwt?.subject ?? "user.id")}`,
          );
          if (jwtConfig.jwks?.rotationInterval !== undefined) {
            lines.push(`rotation_interval = ${jwtConfig.jwks.rotationInterval}`);
          }
          if (jwtConfig.jwks?.gracePeriod !== undefined) {
            lines.push(`grace_period = ${jwtConfig.jwks.gracePeriod}`);
          }
          if (jwtConfig.jwks?.remoteUrl !== undefined) {
            lines.push(`remote_url = ${tomlString(jwtConfig.jwks.remoteUrl)}`);
          }
          if (jwtConfig.jwt?.issuer !== undefined) {
            lines.push(`issuer = ${tomlString(jwtConfig.jwt.issuer)}`);
          }
          if (jwtConfig.jwt?.audience !== undefined) {
            lines.push(
              `audience = ${Array.isArray(jwtConfig.jwt.audience) ? JSON.stringify(jwtConfig.jwt.audience) : tomlString(jwtConfig.jwt.audience)}`,
            );
          }
          if (jwtConfig.jwt?.expirationTime !== undefined) {
            lines.push(
              typeof jwtConfig.jwt.expirationTime === "number"
                ? `expiration_time = ${jwtConfig.jwt.expirationTime}`
                : `expiration_time = ${tomlString(jwtConfig.jwt.expirationTime)}`,
            );
          }
          if (jwtConfig.jwt?.definePayload !== undefined) {
            lines.push(
              `define_payload_json = ${tomlString(JSON.stringify(jwtConfig.jwt.definePayload))}`,
            );
          }
          for (const extra of jwtConfig.jwks?.keyPairConfigs ?? []) {
            lines.push(
              "",
              "[[auth.jwt.key_pair_configs]]",
              `alg = ${tomlString(extra.alg)}`,
            );
            if (extra.crv !== undefined) {
              lines.push(`crv = ${tomlString(extra.crv)}`);
            }
            if (extra.modulusLength !== undefined) {
              lines.push(`modulus_length = ${extra.modulusLength}`);
            }
          }
          return lines;
        })()
      : []),
    ...(passkeyConfig !== undefined
      ? (() => {
          const lines: string[] = [
            "",
            "[auth.passkey]",
            "enabled = true",
          ];
          if (passkeyConfig.rpID !== undefined) {
            lines.push(`rp_id = ${tomlString(passkeyConfig.rpID)}`);
          }
          if (passkeyConfig.rpName !== undefined) {
            lines.push(`rp_name = ${tomlString(passkeyConfig.rpName)}`);
          }
          if (passkeyConfig.origin !== undefined && passkeyConfig.origin !== null) {
            if (typeof passkeyConfig.origin === "string") {
              lines.push(`origin = ${tomlString(passkeyConfig.origin)}`);
            } else {
              lines.push(`origins = ${JSON.stringify(passkeyConfig.origin)}`);
            }
          }
          if (passkeyConfig.advanced?.webAuthnChallengeCookie !== undefined) {
            lines.push(
              `cookie_name = ${tomlString(passkeyConfig.advanced.webAuthnChallengeCookie)}`,
            );
          }
          const selection = passkeyConfig.authenticatorSelection;
          if (selection?.authenticatorAttachment !== undefined) {
            lines.push(
              `authenticator_attachment = ${tomlString(selection.authenticatorAttachment)}`,
            );
          }
          if (selection?.residentKey !== undefined) {
            lines.push(`resident_key = ${tomlString(selection.residentKey)}`);
          }
          if (selection?.requireResidentKey !== undefined) {
            lines.push(
              `require_resident_key = ${selection.requireResidentKey ? "true" : "false"}`,
            );
          }
          if (selection?.userVerification !== undefined) {
            lines.push(
              `user_verification = ${tomlString(selection.userVerification)}`,
            );
          }
          const registration = passkeyConfig.registration;
          if (registration?.supportedAlgorithmIDs !== undefined) {
            lines.push(
              `supported_algorithm_ids = ${JSON.stringify(registration.supportedAlgorithmIDs)}`,
            );
          }
          if (registration?.requireSession !== undefined) {
            lines.push(
              `require_session = ${registration.requireSession ? "true" : "false"}`,
            );
          }
          if (registration?.resolveUser !== undefined) {
            lines.push(
              `resolve_user_json = ${tomlString(JSON.stringify(registration.resolveUser))}`,
            );
          }
          if (registration?.afterVerification !== undefined) {
            lines.push(
              `after_verification_json = ${tomlString(JSON.stringify(registration.afterVerification))}`,
            );
          }
          if (registration?.extensions !== undefined) {
            lines.push(
              `registration_extensions_json = ${tomlString(JSON.stringify(registration.extensions))}`,
            );
          }
          if (passkeyConfig.authentication?.extensions !== undefined) {
            lines.push(
              `authentication_extensions_json = ${tomlString(JSON.stringify(passkeyConfig.authentication.extensions))}`,
            );
          }
          if (passkeyConfig.authentication?.afterVerification?.fail !== undefined) {
            lines.push(
              `authentication_after_verification_fail = ${passkeyConfig.authentication.afterVerification.fail ? "true" : "false"}`,
            );
          }
          return lines;
        })()
      : []),
    ...(siweConfig !== undefined
      ? (() => {
          const lines: string[] = [
            "",
            "[auth.siwe]",
            "enabled = true",
            `domain = ${tomlString(siweConfig.domain)}`,
          ];
          if (siweConfig.emailDomainName !== undefined) {
            lines.push(
              `email_domain_name = ${tomlString(siweConfig.emailDomainName)}`,
            );
          }
          if (siweConfig.anonymous !== undefined) {
            lines.push(
              `anonymous = ${siweConfig.anonymous ? "true" : "false"}`,
            );
          }
          if (siweConfig.nonce !== undefined) {
            lines.push(`nonce_kind = ${tomlString(siweConfig.nonce.kind)}`);
            if (siweConfig.nonce.value !== undefined) {
              lines.push(`nonce_value = ${tomlString(siweConfig.nonce.value)}`);
            }
          }
          if (siweConfig.ensLookup !== undefined) {
            lines.push(
              `ens_lookup_json = ${tomlString(JSON.stringify(siweConfig.ensLookup))}`,
            );
          }
          return lines;
        })()
      : []),
    ...(deviceAuthorizationConfig !== undefined
      ? (() => {
          const lines: string[] = [
            "",
            "[auth.device_authorization]",
            "enabled = true",
          ];
          if (deviceAuthorizationConfig.expiresIn !== undefined) {
            lines.push(
              `expires_in = ${tomlString(deviceAuthorizationConfig.expiresIn)}`,
            );
          }
          if (deviceAuthorizationConfig.interval !== undefined) {
            lines.push(
              `interval = ${tomlString(deviceAuthorizationConfig.interval)}`,
            );
          }
          if (deviceAuthorizationConfig.deviceCodeLength !== undefined) {
            lines.push(
              `device_code_length = ${deviceAuthorizationConfig.deviceCodeLength}`,
            );
          }
          if (deviceAuthorizationConfig.userCodeLength !== undefined) {
            lines.push(
              `user_code_length = ${deviceAuthorizationConfig.userCodeLength}`,
            );
          }
          if (deviceAuthorizationConfig.generateDeviceCode !== undefined) {
            const generator = deviceAuthorizationConfig.generateDeviceCode;
            lines.push(
              `generate_device_code_kind = ${tomlString(generator.kind)}`,
            );
            if (generator.kind === "fixed") {
              lines.push(
                `generate_device_code_value = ${tomlString(generator.value)}`,
              );
            } else if (generator.kind === "sequence") {
              lines.push(
                `generate_device_code_values = ${JSON.stringify(generator.values)}`,
              );
            }
          }
          if (deviceAuthorizationConfig.generateUserCode !== undefined) {
            const generator = deviceAuthorizationConfig.generateUserCode;
            lines.push(
              `generate_user_code_kind = ${tomlString(generator.kind)}`,
            );
            if (generator.kind === "fixed") {
              lines.push(
                `generate_user_code_value = ${tomlString(generator.value)}`,
              );
            } else if (generator.kind === "sequence") {
              lines.push(
                `generate_user_code_values = ${JSON.stringify(generator.values)}`,
              );
            }
          }
          if (deviceAuthorizationConfig.clients !== undefined) {
            lines.push(
              `clients = ${JSON.stringify(deviceAuthorizationConfig.clients)}`,
            );
          }
          if (deviceAuthorizationConfig.verificationUri !== undefined) {
            lines.push(
              `verification_uri = ${tomlString(deviceAuthorizationConfig.verificationUri)}`,
            );
          }
          lines.push(
            `on_device_auth_request_effects = ${JSON.stringify(
              includeProbeFixtures &&
                deviceAuthorizationConfig.onDeviceAuthRequest !== undefined
                ? [deviceAuthorizationConfig.onDeviceAuthRequest]
                : [],
            )}`,
          );
          if (deviceAuthorizationConfig.oauthProviderDeviceGrant) {
            lines.push("oauth_provider_device_grant = true");
          }
          return lines;
        })()
      : []),
    ...(oauthProviderConfig !== undefined
      ? (() => {
          const lines: string[] = [
            "",
            "[auth.oauth_provider]",
            "enabled = true",
            `login_page = ${tomlString(oauthProviderConfig.loginPage!)}`,
            `consent_page = ${tomlString(oauthProviderConfig.consentPage!)}`,
          ];
          const pushArray = (key: string, value: string[] | undefined): void => {
            if (value !== undefined) lines.push(`${key} = ${JSON.stringify(value)}`);
          };
          const pushBool = (key: string, value: boolean | undefined): void => {
            if (value !== undefined) lines.push(`${key} = ${value ? "true" : "false"}`);
          };
          const pushStr = (key: string, value: string | undefined): void => {
            if (value !== undefined) lines.push(`${key} = ${tomlString(value)}`);
          };
          const pushNum = (key: string, value: number | undefined): void => {
            if (value !== undefined) lines.push(`${key} = ${value}`);
          };
          pushArray("scopes", oauthProviderConfig.scopes);
          pushBool("require_openid", oauthProviderConfig.requireOpenId);
          pushBool(
            "allow_dynamic_client_registration",
            oauthProviderConfig.allowDynamicClientRegistration,
          );
          pushBool(
            "allow_unauthenticated_client_registration",
            oauthProviderConfig.allowUnauthenticatedClientRegistration,
          );
          pushBool(
            "allow_public_client_prelogin",
            oauthProviderConfig.allowPublicClientPrelogin,
          );
          pushBool("disable_jwt_plugin", oauthProviderConfig.disableJwtPlugin);
          pushArray("grant_types", oauthProviderConfig.grantTypes);
          pushArray(
            "allow_insecure_redirect_origins",
            oauthProviderConfig.allowInsecureRedirectOrigins,
          );
          pushArray(
            "validate_redirect_origins",
            oauthProviderConfig.validateRedirectOrigins,
          );
          pushStr("pairwise_secret", oauthProviderConfig.pairwiseSecret);
          pushArray(
            "client_registration_default_scopes",
            oauthProviderConfig.clientRegistrationDefaultScopes,
          );
          pushArray(
            "client_registration_allowed_scopes",
            oauthProviderConfig.clientRegistrationAllowedScopes,
          );
          pushBool(
            "client_registration_require_pkce",
            oauthProviderConfig.clientRegistrationRequirePKCE,
          );
          pushStr(
            "client_registration_default_application_type",
            oauthProviderConfig.clientRegistrationDefaultApplicationType,
          );
          pushNum(
            "client_registration_client_secret_expiration",
            oauthProviderConfig.clientRegistrationClientSecretExpiration,
          );
          pushStr(
            "prefix_client_secret",
            oauthProviderConfig.prefixClientSecret,
          );
          pushStr("store_client_secret", oauthProviderConfig.storeClientSecret);
          pushArray(
            "advertised_scopes_supported",
            oauthProviderConfig.advertisedScopesSupported,
          );
          pushArray(
            "advertised_claims_supported",
            oauthProviderConfig.advertisedClaimsSupported,
          );
          pushArray(
            "advertised_token_endpoint_auth_methods_supported",
            oauthProviderConfig.advertisedTokenEndpointAuthMethodsSupported,
          );
          pushStr(
            "client_reference_mode",
            oauthProviderConfig.clientReferenceMode,
          );
          pushStr(
            "client_reference_value",
            oauthProviderConfig.clientReferenceValue,
          );
          if (oauthProviderConfig.clientPrivileges !== undefined) {
            lines.push(
              `client_privileges_json = ${tomlString(JSON.stringify(oauthProviderConfig.clientPrivileges))}`,
            );
          }
          pushArray(
            "trusted_client_ids",
            oauthProviderConfig.trustedClientIds,
          );
          pushBool(
            "allow_client_key_rotation",
            oauthProviderConfig.allowClientKeyRotation,
          );
          pushNum(
            "assertion_max_lifetime",
            oauthProviderConfig.assertionMaxLifetime,
          );
          pushNum(
            "assertion_clock_tolerance",
            oauthProviderConfig.assertionClockTolerance,
          );
          pushNum("code_expires_in", oauthProviderConfig.codeExpiresIn);
          pushNum(
            "access_token_expires_in",
            oauthProviderConfig.accessTokenExpiresIn,
          );
          pushNum(
            "m2m_access_token_expires_in",
            oauthProviderConfig.m2mAccessTokenExpiresIn,
          );
          pushNum(
            "id_token_expires_in",
            oauthProviderConfig.idTokenExpiresIn,
          );
          pushNum(
            "refresh_token_expires_in",
            oauthProviderConfig.refreshTokenExpiresIn,
          );
          pushNum(
            "refresh_token_reuse_interval",
            oauthProviderConfig.refreshTokenReuseInterval,
          );
          pushStr(
            "prefix_opaque_access_token",
            oauthProviderConfig.prefixOpaqueAccessToken,
          );
          pushStr(
            "prefix_refresh_token",
            oauthProviderConfig.prefixRefreshToken,
          );
          pushNum(
            "dpop_proof_max_age",
            oauthProviderConfig.dpopProofMaxAgeSeconds,
          );
          pushArray(
            "dpop_signing_algorithms",
            oauthProviderConfig.dpopSigningAlgorithms,
          );
          if (oauthProviderConfig.signup !== undefined) {
            pushStr("signup_page", oauthProviderConfig.signup.page);
            pushBool(
              "signup_should_redirect",
              oauthProviderConfig.signup.shouldRedirect,
            );
            pushStr(
              "signup_redirect_page",
              oauthProviderConfig.signup.redirectPage,
            );
          }
          if (oauthProviderConfig.selectAccount !== undefined) {
            pushStr(
              "select_account_page",
              oauthProviderConfig.selectAccount.page,
            );
            pushBool(
              "select_account_should_redirect",
              oauthProviderConfig.selectAccount.shouldRedirect,
            );
          }
          if (oauthProviderConfig.postLogin !== undefined) {
            pushStr("post_login_page", oauthProviderConfig.postLogin.page);
            if (oauthProviderConfig.postLogin.shouldRedirect !== undefined) {
              lines.push(
                `post_login_should_redirect = ${tomlString(
                  typeof oauthProviderConfig.postLogin.shouldRedirect === "boolean"
                    ? oauthProviderConfig.postLogin.shouldRedirect
                      ? "always"
                      : "never"
                    : oauthProviderConfig.postLogin.shouldRedirect,
                )}`,
              );
            }
            pushStr(
              "post_login_consent_reference_id",
              oauthProviderConfig.postLogin.consentReferenceId,
            );
          }
          if (oauthProviderConfig.initialAccessTokens !== undefined) {
            lines.push(
              `initial_access_tokens_json = ${tomlString(JSON.stringify(oauthProviderConfig.initialAccessTokens))}`,
            );
          }
          if (oauthProviderConfig.resources !== undefined) {
            lines.push(
              `resources_json = ${tomlString(JSON.stringify(oauthProviderConfig.resources))}`,
            );
          }
          pushStr("resource_seed_mode", oauthProviderConfig.resourceSeedMode);
          pushStr("resource_seed_scope", oauthProviderConfig.resourceSeedScope);
          pushBool(
            "enforce_per_client_resources",
            oauthProviderConfig.enforcePerClientResources,
          );
          pushArray(
            "client_registration_default_resources",
            oauthProviderConfig.clientRegistrationDefaultResources,
          );
          pushArray(
            "client_registration_allowed_resources",
            oauthProviderConfig.clientRegistrationAllowedResources,
          );
          pushArray(
            "identifier_validator_allowed_prefixes",
            oauthProviderConfig.identifierValidatorAllowedPrefixes,
          );
          pushArray(
            "identifier_validator_denied_prefixes",
            oauthProviderConfig.identifierValidatorDeniedPrefixes,
          );
          if (oauthProviderConfig.resourcePrivileges !== undefined) {
            lines.push(
              `resource_privileges_json = ${tomlString(JSON.stringify(oauthProviderConfig.resourcePrivileges))}`,
            );
          }
          return lines;
        })()
      : []),
    ...(mcpConfig !== undefined
      ? [
          "",
          "[auth.mcp]",
          "enabled = true",
          `resource = ${tomlString(mcpConfig.resource)}`,
          ...(mcpConfig.path !== undefined ? [`path = ${tomlString(mcpConfig.path)}`] : []),
          ...(mcpConfig.name !== undefined ? [`name = ${tomlString(mcpConfig.name)}`] : []),
          ...(mcpConfig.version !== undefined ? [`version = ${tomlString(mcpConfig.version)}`] : []),
          ...(mcpConfig.requiredScopes !== undefined
            ? [`required_scopes = ${JSON.stringify(mcpConfig.requiredScopes)}`]
            : []),
          ...(mcpConfig.challengeScopes !== undefined
            ? [`challenge_scopes = ${JSON.stringify(mcpConfig.challengeScopes)}`]
            : []),
          ...(mcpConfig.issuer !== undefined ? [`issuer = ${tomlString(mcpConfig.issuer)}`] : []),
          ...(mcpConfig.jwksUrl !== undefined ? [`jwks_url = ${tomlString(mcpConfig.jwksUrl)}`] : []),
          ...(mcpConfig.refreshTokenReuseInterval !== undefined
            ? [`refresh_token_reuse_interval = ${mcpConfig.refreshTokenReuseInterval}`]
            : []),
        ]
      : []),
    ...(cimdConfig !== undefined
      ? [
          "",
          "[auth.cimd]",
          "enabled = true",
          ...(cimdConfig.metadataProfile !== undefined
            ? [`metadata_profile = ${tomlString(cimdConfig.metadataProfile)}`]
            : []),
          ...(cimdConfig.metadataRevalidationInterval !== undefined
            ? [`metadata_revalidation_interval = ${typeof cimdConfig.metadataRevalidationInterval === "string" ? 0 : cimdConfig.metadataRevalidationInterval}`]
            : []),
          ...(cimdConfig.metadataStaleIfError !== undefined
            ? [`metadata_stale_if_error = ${typeof cimdConfig.metadataStaleIfError === "string" ? 0 : cimdConfig.metadataStaleIfError}`]
            : []),
          ...(cimdConfig.maxCacheEntries !== undefined
            ? [`max_cache_entries = ${cimdConfig.maxCacheEntries}`]
            : []),
          ...(cimdConfig.originBoundFields !== undefined
            ? [`origin_bound_fields = ${JSON.stringify(cimdConfig.originBoundFields)}`]
            : []),
          ...(cimdConfig.metadataFetchPolicy?.minimumFetchInterval !== undefined
            ? [`minimum_fetch_interval = ${typeof cimdConfig.metadataFetchPolicy.minimumFetchInterval === "string" ? 0 : cimdConfig.metadataFetchPolicy.minimumFetchInterval}`]
            : []),
          ...(cimdConfig.metadataFetchPolicy?.maximumConcurrentFetches !== undefined
            ? [`maximum_concurrent_fetches = ${cimdConfig.metadataFetchPolicy.maximumConcurrentFetches}`]
            : []),
          ...(cimdConfig.metadataFetchPolicy?.maximumConcurrentFetchesPerOrigin !== undefined
            ? [`maximum_concurrent_fetches_per_origin = ${cimdConfig.metadataFetchPolicy.maximumConcurrentFetchesPerOrigin}`]
            : []),
          ...(cimdConfig.metadataFetchPolicy?.maximumFetchesPerMinute !== undefined
            ? [`maximum_fetches_per_minute = ${cimdConfig.metadataFetchPolicy.maximumFetchesPerMinute}`]
            : []),
          ...(cimdConfig.metadataFetchPolicy?.maximumFetchesPerOriginPerMinute !== undefined
            ? [`maximum_fetches_per_origin_per_minute = ${cimdConfig.metadataFetchPolicy.maximumFetchesPerOriginPerMinute}`]
            : []),
          ...(cimdConfig.allowedOrigins !== undefined
            ? [`allowed_origins = ${JSON.stringify(cimdConfig.allowedOrigins)}`]
            : []),
          ...(cimdConfig.allowCrossOriginJwks !== undefined
            ? [`allow_cross_origin_jwks = ${cimdConfig.allowCrossOriginJwks ? "true" : "false"}`]
            : []),
          ...(cimdConfig.crossOriginJwksOrigins !== undefined
            ? [`cross_origin_jwks_origins = ${JSON.stringify(cimdConfig.crossOriginJwksOrigins)}`]
            : []),
          ...(cimdConfig.clientStoreEnabled !== undefined
            ? [`client_store_enabled = ${cimdConfig.clientStoreEnabled ? "true" : "false"}`]
            : []),
        ]
      : []),
    ...(ssoConfig !== undefined
      ? [
          "",
          "[auth.sso]",
          "enabled = true",
          ...(ssoConfig.domainVerification !== undefined
            ? [
                `domain_verification_enabled = ${ssoConfig.domainVerification.enabled === true ? "true" : "false"}`,
                ...(ssoConfig.domainVerification.tokenPrefix !== undefined
                  ? [`domain_verification_token_prefix = ${tomlString(ssoConfig.domainVerification.tokenPrefix)}`]
                  : []),
              ]
            : []),
          ...(ssoConfig.providersLimit !== undefined
            ? [`providers_limit = ${ssoConfig.providersLimit}`]
            : []),
          ...(ssoConfig.disableImplicitSignUp !== undefined
            ? [`disable_implicit_sign_up = ${ssoConfig.disableImplicitSignUp ? "true" : "false"}`]
            : []),
          ...(ssoConfig.trustEmailVerified !== undefined
            ? [`trust_email_verified = ${ssoConfig.trustEmailVerified ? "true" : "false"}`]
            : []),
          ...(ssoConfig.defaultOverrideUserInfo !== undefined
            ? [`default_override_user_info = ${ssoConfig.defaultOverrideUserInfo ? "true" : "false"}`]
            : []),
          ...(ssoConfig.provisionUserOnEveryLogin !== undefined
            ? [`provision_user_on_every_login = ${ssoConfig.provisionUserOnEveryLogin ? "true" : "false"}`]
            : []),
          ...(ssoConfig.organizationProvisioning?.disabled !== undefined
            ? [`organization_provisioning_disabled = ${ssoConfig.organizationProvisioning.disabled ? "true" : "false"}`]
            : []),
          ...(ssoConfig.organizationProvisioning?.defaultRole !== undefined
            ? [`organization_provisioning_default_role = ${tomlString(ssoConfig.organizationProvisioning.defaultRole)}`]
            : []),
          ...(ssoConfig.redirectURI !== undefined
            ? [`redirect_uri = ${tomlString(ssoConfig.redirectURI)}`]
            : []),
          ...(ssoConfig.dnsResolver !== undefined
            ? [`dns_resolver = ${tomlString(ssoConfig.dnsResolver)}`]
            : []),
          ...(ssoConfig.saml !== undefined
            ? [
                ...(ssoConfig.saml.enableSingleLogout !== undefined
                  ? [
                      `saml_enable_single_logout = ${ssoConfig.saml.enableSingleLogout ? "true" : "false"}`,
                    ]
                  : []),
                ...(ssoConfig.saml.allowIdpInitiated !== undefined
                  ? [
                      `saml_allow_idp_initiated = ${ssoConfig.saml.allowIdpInitiated ? "true" : "false"}`,
                    ]
                  : []),
                ...(ssoConfig.saml.enableInResponseToValidation !== undefined
                  ? [
                      `saml_enable_in_response_to_validation = ${ssoConfig.saml.enableInResponseToValidation ? "true" : "false"}`,
                    ]
                  : []),
                ...(ssoConfig.saml.requestTTL !== undefined
                  ? [`saml_request_ttl = ${ssoConfig.saml.requestTTL}`]
                  : []),
                ...(ssoConfig.saml.logoutRequestTTL !== undefined
                  ? [`saml_logout_request_ttl = ${ssoConfig.saml.logoutRequestTTL}`]
                  : []),
                ...(ssoConfig.saml.clockSkew !== undefined
                  ? [`saml_clock_skew = ${ssoConfig.saml.clockSkew}`]
                  : []),
                ...(ssoConfig.saml.requireTimestamps !== undefined
                  ? [
                      `saml_require_timestamps = ${ssoConfig.saml.requireTimestamps ? "true" : "false"}`,
                    ]
                  : []),
                ...(ssoConfig.saml.maxResponseSize !== undefined
                  ? [`saml_max_response_size = ${ssoConfig.saml.maxResponseSize}`]
                  : []),
                ...(ssoConfig.saml.maxMetadataSize !== undefined
                  ? [`saml_max_metadata_size = ${ssoConfig.saml.maxMetadataSize}`]
                  : []),
                ...(ssoConfig.saml.wantLogoutRequestSigned !== undefined
                  ? [
                      `saml_want_logout_request_signed = ${ssoConfig.saml.wantLogoutRequestSigned ? "true" : "false"}`,
                    ]
                  : []),
                ...(ssoConfig.saml.wantLogoutResponseSigned !== undefined
                  ? [
                      `saml_want_logout_response_signed = ${ssoConfig.saml.wantLogoutResponseSigned ? "true" : "false"}`,
                    ]
                  : []),
                ...(ssoConfig.saml.idpInitiatedCallbackUrl !== undefined
                  ? [
                      `saml_idp_initiated_callback_url = ${tomlString(ssoConfig.saml.idpInitiatedCallbackUrl)}`,
                    ]
                  : []),
                ...(ssoConfig.saml.algorithms?.onDeprecated !== undefined
                  ? [
                      `saml_algorithms_on_deprecated = ${tomlString(ssoConfig.saml.algorithms.onDeprecated)}`,
                    ]
                  : []),
                ...(ssoConfig.saml.algorithms?.allowedSignatureAlgorithms !== undefined
                  ? [
                      `saml_allowed_signature_algorithms = ${JSON.stringify(ssoConfig.saml.algorithms.allowedSignatureAlgorithms)}`,
                    ]
                  : []),
                ...(ssoConfig.saml.algorithms?.allowedDigestAlgorithms !== undefined
                  ? [
                      `saml_allowed_digest_algorithms = ${JSON.stringify(ssoConfig.saml.algorithms.allowedDigestAlgorithms)}`,
                    ]
                  : []),
                ...(ssoConfig.saml.algorithms?.allowedKeyEncryptionAlgorithms !== undefined
                  ? [
                      `saml_allowed_key_encryption_algorithms = ${JSON.stringify(ssoConfig.saml.algorithms.allowedKeyEncryptionAlgorithms)}`,
                    ]
                  : []),
                ...(ssoConfig.saml.algorithms?.allowedDataEncryptionAlgorithms !== undefined
                  ? [
                      `saml_allowed_data_encryption_algorithms = ${JSON.stringify(ssoConfig.saml.algorithms.allowedDataEncryptionAlgorithms)}`,
                    ]
                  : []),
              ]
            : []),
          ...(ssoConfig.defaultSSO ?? []).flatMap((entry) => [
            "",
            "[[auth.sso.default_sso]]",
            `provider_id = ${tomlString(entry.providerId)}`,
            `domain = ${tomlString(entry.domain)}`,
            ...(entry.oidcConfig.issuer !== undefined
              ? [`issuer = ${tomlString(entry.oidcConfig.issuer)}`]
              : []),
            ...(entry.oidcConfig.clientId !== undefined
              ? [`client_id = ${tomlString(entry.oidcConfig.clientId)}`]
              : []),
            ...(entry.oidcConfig.clientSecret !== undefined
              ? [`client_secret = ${tomlString(entry.oidcConfig.clientSecret)}`]
              : []),
            ...(entry.oidcConfig.authorizationEndpoint !== undefined
              ? [
                  `authorization_endpoint = ${tomlString(entry.oidcConfig.authorizationEndpoint)}`,
                ]
              : []),
            ...(entry.oidcConfig.tokenEndpoint !== undefined
              ? [`token_endpoint = ${tomlString(entry.oidcConfig.tokenEndpoint)}`]
              : []),
            ...(entry.oidcConfig.jwksEndpoint !== undefined
              ? [`jwks_endpoint = ${tomlString(entry.oidcConfig.jwksEndpoint)}`]
              : []),
            ...(entry.oidcConfig.userInfoEndpoint !== undefined
              ? [
                  `user_info_endpoint = ${tomlString(entry.oidcConfig.userInfoEndpoint)}`,
                ]
              : []),
            ...(entry.oidcConfig.discoveryEndpoint !== undefined
              ? [
                  `discovery_endpoint = ${tomlString(entry.oidcConfig.discoveryEndpoint)}`,
                ]
              : []),
            ...(entry.oidcConfig.tokenEndpointAuthentication !== undefined
              ? [
                  `token_endpoint_authentication = ${tomlString(entry.oidcConfig.tokenEndpointAuthentication)}`,
                ]
              : []),
            ...(entry.oidcConfig.pkce !== undefined
              ? [`pkce = ${entry.oidcConfig.pkce ? "true" : "false"}`]
              : []),
            ...(entry.oidcConfig.scopes !== undefined
              ? [`scopes = ${JSON.stringify(entry.oidcConfig.scopes)}`]
              : []),
            ...(entry.oidcConfig.overrideUserInfo !== undefined
              ? [
                  `override_user_info = ${entry.oidcConfig.overrideUserInfo ? "true" : "false"}`,
                ]
              : []),
          ]),
          ...(ssoConfig.resolveUser !== undefined
            ? [
                `resolve_user_mode = ${tomlString(ssoConfig.resolveUser.mode)}`,
                ...(ssoConfig.resolveUser.scimConnectionId !== undefined
                  ? [
                      `resolve_user_scim_connection_id = ${tomlString(ssoConfig.resolveUser.scimConnectionId)}`,
                    ]
                  : []),
                ...(ssoConfig.resolveUser.rejectCode !== undefined
                  ? [
                      `resolve_user_reject_code = ${tomlString(ssoConfig.resolveUser.rejectCode)}`,
                    ]
                  : []),
                ...(ssoConfig.resolveUser.rejectMessage !== undefined
                  ? [
                      `resolve_user_reject_message = ${tomlString(ssoConfig.resolveUser.rejectMessage)}`,
                    ]
                  : []),
              ]
            : []),
        ]
      : []),
    ...(scimConfig !== undefined
      ? [
          "",
          "[auth.scim]",
          "enabled = true",
          ...(scimConfig.managedConnections !== undefined
            ? [
                "managed_connections_enabled = true",
                ...(scimConfig.managedConnections.credentialHashSecret !== undefined
                  ? [
                      `managed_credential_hash_secret = ${tomlString(scimConfig.managedConnections.credentialHashSecret)}`,
                    ]
                  : []),
                ...(scimConfig.managedConnections.maxActiveCredentials !== undefined
                  ? [
                      `managed_max_active_credentials = ${scimConfig.managedConnections.maxActiveCredentials}`,
                    ]
                  : []),
                ...(scimConfig.managedConnections.lastUsedWriteIntervalSeconds !== undefined
                  ? [
                      `managed_last_used_write_interval_seconds = ${scimConfig.managedConnections.lastUsedWriteIntervalSeconds}`,
                    ]
                  : []),
              ]
            : []),
          ...(scimConfig.dynamicCredentials !== undefined
            ? ["dynamic_auth_enabled = true"]
            : []),
          ...(scimConfig.identity !== undefined
            ? [
                ...(scimConfig.identity.resolveMode !== undefined
                  ? [
                      `identity_resolve_mode = ${tomlString(scimConfig.identity.resolveMode)}`,
                    ]
                  : []),
                ...(scimConfig.identity.linkProfile !== undefined
                  ? [
                      `identity_link_profile = ${tomlString(scimConfig.identity.linkProfile)}`,
                    ]
                  : []),
                ...(scimConfig.identity.linkEmails !== undefined
                  ? [
                      `identity_link_emails = ${JSON.stringify(scimConfig.identity.linkEmails)}`,
                    ]
                  : []),
                ...(scimConfig.identity.rejectCode !== undefined
                  ? [
                      `identity_reject_code = ${tomlString(scimConfig.identity.rejectCode)}`,
                    ]
                  : []),
                ...(scimConfig.identity.rejectMessage !== undefined
                  ? [
                      `identity_reject_message = ${tomlString(scimConfig.identity.rejectMessage)}`,
                    ]
                  : []),
              ]
            : []),
          ...(scimConfig.organizationProjection !== undefined
            ? [
                `organization_projection_enabled = ${scimConfig.organizationProjection.enabled === true ? "true" : "false"}`,
                ...(scimConfig.organizationProjection.membershipSource !== undefined
                  ? [
                      `organization_membership_source = ${tomlString(scimConfig.organizationProjection.membershipSource)}`,
                    ]
                  : []),
                ...(scimConfig.organizationProjection.defaultRole !== undefined
                  ? [
                      `organization_default_role = ${tomlString(scimConfig.organizationProjection.defaultRole)}`,
                    ]
                  : []),
              ]
            : []),
          ...(scimConfig.compatibility?.microsoftEntra?.acceptLegacyGroupSchema !== undefined
            ? [
                `entra_accept_legacy_group_schema = ${scimConfig.compatibility.microsoftEntra.acceptLegacyGroupSchema ? "true" : "false"}`,
              ]
            : []),
          ...(scimConfig.connections ?? []).flatMap((connection) => [
            "",
            "[[auth.scim.connections]]",
            `id = ${tomlString(connection.id)}`,
            ...(connection.provisioningDomainId !== undefined
              ? [
                  `provisioning_domain_id = ${tomlString(connection.provisioningDomainId)}`,
                ]
              : []),
            ...connection.credentials.flatMap((credential) => [
              "",
              "[[auth.scim.connections.credentials]]",
              `id = ${tomlString(credential.id)}`,
              `token = ${tomlString(credential.token)}`,
              ...(credential.scopes !== undefined
                ? [`scopes = ${JSON.stringify(credential.scopes)}`]
                : []),
              ...(credential.expiresInSeconds !== undefined
                ? [
                    `expires_at_unix_ms = ${Date.now() + credential.expiresInSeconds * 1000}`,
                  ]
                : []),
            ]),
          ]),
          ...(scimConfig.dynamicCredentials !== undefined
            ? scimConfig.dynamicCredentials.flatMap((credential) => [
                "",
                "[[auth.scim.dynamic_credentials]]",
                `token = ${tomlString(credential.token)}`,
                ...(credential.kind !== undefined
                  ? [`kind = ${tomlString(credential.kind)}`]
                  : []),
                ...(credential.connectionId !== undefined
                  ? [`connection_id = ${tomlString(credential.connectionId)}`]
                  : []),
                ...(credential.provisioningDomainId !== undefined
                  ? [
                      `provisioning_domain_id = ${tomlString(credential.provisioningDomainId)}`,
                    ]
                  : []),
                ...(credential.credentialId !== undefined
                  ? [`credential_id = ${tomlString(credential.credentialId)}`]
                  : []),
                ...(credential.scopes !== undefined
                  ? [`scopes = ${JSON.stringify(credential.scopes)}`]
                  : []),
                ...(credential.expiresInSeconds !== undefined
                  ? [
                      `expires_at_unix_ms = ${Date.now() + credential.expiresInSeconds * 1000}`,
                    ]
                  : []),
                ...(credential.connection !== undefined
                  ? [
                      `resolved_connection_id = ${tomlString(credential.connection.id)}`,
                      `resolved_provisioning_domain_id = ${tomlString(credential.connection.provisioningDomainId)}`,
                    ]
                  : []),
              ])
            : []),
          ...(scimConfig.organizationProjection?.roleMappings ?? []).flatMap(
            (mapping) => [
              "",
              "[[auth.scim.role_mappings]]",
              ...(mapping.groupExternalId !== undefined
                ? [
                    `group_external_id = ${tomlString(mapping.groupExternalId)}`,
                  ]
                : []),
              ...(mapping.groupDisplayName !== undefined
                ? [
                    `group_display_name = ${tomlString(mapping.groupDisplayName)}`,
                  ]
                : []),
              `roles = ${JSON.stringify(mapping.roles)}`,
            ],
          ),
        ]
      : []),
    ...(oauthProxyEnabled && oauthProxyConfig !== undefined
      ? [
          "",
          "[auth.oauth_proxy]",
          "enabled = true",
          ...(oauthProxyConfig.currentURL !== undefined
            ? [`current_url = ${tomlString(oauthProxyConfig.currentURL)}`]
            : []),
          ...(oauthProxyConfig.productionURL !== undefined
            ? [`production_url = ${tomlString(oauthProxyConfig.productionURL)}`]
            : []),
          ...(oauthProxyConfig.maxAge !== undefined
            ? [`max_age = ${oauthProxyConfig.maxAge}`]
            : []),
          ...(oauthProxyConfig.secretsEnv !== undefined
            ? [`secrets_env = ${tomlString(oauthProxyConfig.secretsEnv)}`]
            : oauthProxyConfig.secretEnv !== undefined
              ? [`secret_env = ${tomlString(oauthProxyConfig.secretEnv)}`]
              : oauthProxyConfig.secret !== undefined
                ? [`secret_env = "BLOOD_PROFILE_OAUTH_PROXY_SECRET"`]
                : []),
        ]
      : []),
    ...(twoFactorConfig !== undefined
      ? [
          "",
          "[auth.two_factor]",
          "enabled = true",
          ...(twoFactorConfig.issuer !== undefined
            ? [`issuer = ${tomlString(twoFactorConfig.issuer)}`]
            : []),
          ...(twoFactorConfig.twoFactorTable !== undefined
            ? [`table = ${tomlString(twoFactorConfig.twoFactorTable)}`]
            : []),
          `skip_verification_on_enable = ${twoFactorConfig.skipVerificationOnEnable ? "true" : "false"}`,
          `allow_passwordless = ${twoFactorConfig.allowPasswordless ? "true" : "false"}`,
          ...(twoFactorConfig.twoFactorCookieMaxAge !== undefined
            ? [`two_factor_cookie_max_age = ${twoFactorConfig.twoFactorCookieMaxAge}`]
            : []),
          ...(twoFactorConfig.trustDeviceMaxAge !== undefined
            ? [`trust_device_max_age = ${twoFactorConfig.trustDeviceMaxAge}`]
            : []),
          ...(twoFactorConfig.totp !== undefined
            ? [
                ...(twoFactorConfig.totp.digits !== undefined
                  ? [`totp_digits = ${twoFactorConfig.totp.digits}`]
                  : []),
                ...(twoFactorConfig.totp.period !== undefined
                  ? [`totp_period = ${twoFactorConfig.totp.period}`]
                  : []),
                ...(twoFactorConfig.totp.disable !== undefined
                  ? [`totp_disable = ${twoFactorConfig.totp.disable ? "true" : "false"}`]
                  : []),
                ...(twoFactorConfig.totp.allowPasswordless !== undefined
                  ? [
                      `totp_allow_passwordless = ${twoFactorConfig.totp.allowPasswordless ? "true" : "false"}`,
                    ]
                  : []),
              ]
            : []),
          ...(twoFactorConfig.otp !== undefined
            ? [
                `otp_configured = ${twoFactorConfig.otp.sendOTP !== undefined ? "true" : "false"}`,
                ...(twoFactorConfig.otp.period !== undefined
                  ? [`otp_period = ${twoFactorConfig.otp.period}`]
                  : []),
                ...(twoFactorConfig.otp.digits !== undefined
                  ? [`otp_digits = ${twoFactorConfig.otp.digits}`]
                  : []),
                ...(twoFactorConfig.otp.allowedAttempts !== undefined
                  ? [`otp_allowed_attempts = ${twoFactorConfig.otp.allowedAttempts}`]
                  : []),
                ...(twoFactorConfig.otp.storeOTP !== undefined
                  ? [`otp_store = ${tomlString(twoFactorConfig.otp.storeOTP)}`]
                  : []),
                ...(twoFactorConfig.otp.sendOTP !== undefined
                  ? [
                      `otp_delivery_channel = ${tomlString(twoFactorConfig.otp.sendOTP.channel)}`,
                      `otp_delivery_template = ${tomlString(twoFactorConfig.otp.sendOTP.template)}`,
                      `otp_delivery_effects = ${JSON.stringify(
                        includeProbeFixtures &&
                          twoFactorConfig.otp.sendOTP.effect !== undefined
                          ? [twoFactorConfig.otp.sendOTP.effect]
                          : [],
                      )}`,
                    ]
                  : []),
              ]
            : []),
          ...(twoFactorConfig.backupCodes !== undefined
            ? [
                ...(twoFactorConfig.backupCodes.storeBackupCodes !== undefined
                  ? [
                      `backup_store = ${tomlString(twoFactorConfig.backupCodes.storeBackupCodes)}`,
                    ]
                  : []),
                ...(twoFactorConfig.backupCodes.amount !== undefined
                  ? [`backup_amount = ${twoFactorConfig.backupCodes.amount}`]
                  : []),
                ...(twoFactorConfig.backupCodes.length !== undefined
                  ? [`backup_length = ${twoFactorConfig.backupCodes.length}`]
                  : []),
                ...(twoFactorConfig.backupCodes.allowPasswordless !== undefined
                  ? [
                      `backup_allow_passwordless = ${twoFactorConfig.backupCodes.allowPasswordless ? "true" : "false"}`,
                    ]
                  : []),
              ]
            : []),
          ...(twoFactorConfig.accountLockout !== undefined
            ? [
                ...(twoFactorConfig.accountLockout.enabled !== undefined
                  ? [
                      `account_lockout_enabled = ${twoFactorConfig.accountLockout.enabled ? "true" : "false"}`,
                    ]
                  : []),
                ...(twoFactorConfig.accountLockout.maxFailedAttempts !== undefined
                  ? [
                      `account_lockout_max_failed_attempts = ${twoFactorConfig.accountLockout.maxFailedAttempts}`,
                    ]
                  : []),
                ...(twoFactorConfig.accountLockout.durationSeconds !== undefined
                  ? [
                      `account_lockout_duration_seconds = ${twoFactorConfig.accountLockout.durationSeconds}`,
                    ]
                  : []),
              ]
            : []),
        ]
      : []),
    ...(organizationConfig !== undefined
      ? [
          "",
          "[auth.organization]",
          "enabled = true",
          `allow_user_to_create_organization = ${(organizationConfig.allowUserToCreateOrganization ?? true) ? "true" : "false"}`,
          ...(organizationConfig.organizationLimit !== undefined
            ? [`organization_limit = ${organizationConfig.organizationLimit}`]
            : []),
          `creator_role = ${tomlString(organizationConfig.creatorRole ?? "owner")}`,
          ...(organizationConfig.membershipLimit !== undefined
            ? [`membership_limit = ${organizationConfig.membershipLimit}`]
            : []),
          ...(organizationConfig.invitationExpiresIn !== undefined
            ? [`invitation_expires_in = ${organizationConfig.invitationExpiresIn}`]
            : []),
          ...(organizationConfig.invitationLimit !== undefined
            ? [`invitation_limit = ${organizationConfig.invitationLimit}`]
            : []),
          `cancel_pending_invitations_on_reinvite = ${organizationConfig.cancelPendingInvitationsOnReInvite ? "true" : "false"}`,
          ...(organizationConfig.requireEmailVerificationOnInvitation !== undefined
            ? [`require_email_verification_on_invitation = ${organizationConfig.requireEmailVerificationOnInvitation ? "true" : "false"}`]
            : []),
          `disable_organization_deletion = ${organizationConfig.disableOrganizationDeletion ? "true" : "false"}`,
          `send_invitation_email = ${organizationConfig.invitationEmail !== undefined ? "true" : "false"}`,
          ...(organizationConfig.invitationEmail !== undefined
            ? [
                `invitation_template = ${tomlString(organizationConfig.invitationEmail.template)}`,
                `invitation_effects = ${JSON.stringify(
                  includeProbeFixtures &&
                    organizationConfig.invitationEmail.effect !== undefined
                    ? [organizationConfig.invitationEmail.effect]
                    : [],
                )}`,
              ]
            : [`invitation_template = ""`, `invitation_effects = []`]),
          ...(organizationConfig.teams !== undefined
            ? [
                `teams_enabled = ${organizationConfig.teams.enabled ? "true" : "false"}`,
                `teams_default_team_enabled = ${(organizationConfig.teams.defaultTeam?.enabled ?? true) ? "true" : "false"}`,
                ...(organizationConfig.teams.maximumTeams !== undefined
                  ? [`teams_maximum_teams = ${organizationConfig.teams.maximumTeams}`]
                  : []),
                ...(organizationConfig.teams.maximumMembersPerTeam !== undefined
                  ? [
                      `teams_maximum_members_per_team = ${organizationConfig.teams.maximumMembersPerTeam}`,
                    ]
                  : []),
                `teams_allow_removing_all_teams = ${organizationConfig.teams.allowRemovingAllTeams ? "true" : "false"}`,
              ]
            : []),
          ...(organizationConfig.dynamicAccessControl !== undefined
            ? [
                `dynamic_access_control_enabled = ${organizationConfig.dynamicAccessControl.enabled ? "true" : "false"}`,
                ...(organizationConfig.dynamicAccessControl
                  .maximumRolesPerOrganization !== undefined
                  ? [
                      `dynamic_maximum_roles_per_organization = ${organizationConfig.dynamicAccessControl.maximumRolesPerOrganization}`,
                    ]
                  : []),
              ]
            : []),
          ...(organizationConfig.statements !== undefined
            ? Object.entries(organizationConfig.statements).flatMap(
                ([resource, actions]) => [
                  "",
                  "[[auth.organization.statements]]",
                  `resource = ${tomlString(resource)}`,
                  `actions = ${JSON.stringify(actions)}`,
                ],
              )
            : []),
          ...(organizationConfig.roles !== undefined
            ? Object.entries(organizationConfig.roles).flatMap(
                ([roleName, roleStatements]) =>
                  Object.entries(roleStatements).flatMap(
                    ([resource, actions]) => [
                      "",
                      "[[auth.organization.role_statements]]",
                      `role = ${tomlString(roleName)}`,
                      `resource = ${tomlString(resource)}`,
                      `actions = ${JSON.stringify(actions)}`,
                    ],
                  ),
              )
            : []),
          ...(includeProbeFixtures && organizationConfig.hooks !== undefined
            ? organizationConfig.hooks.flatMap((hook) => [
                "",
                "[[auth.organization.hooks]]",
                `kind = ${tomlString(hook.hook.slice("organization.".length))}`,
                `name = ${tomlString(hook.name)}`,
                ...(hook.vetoValue !== undefined
                  ? [`veto_value = ${tomlString(hook.vetoValue)}`]
                  : []),
                ...(hook.data !== undefined
                  ? [`data_json = ${tomlString(JSON.stringify(hook.data))}`]
                  : []),
              ])
            : []),
        ]
      : []),
    ...(adminConfig !== undefined
      ? [
          "",
          "[auth.admin]",
          "enabled = true",
          ...(adminConfig.defaultRole !== undefined
            ? [`default_role = ${tomlString(adminConfig.defaultRole)}`]
            : []),
          ...(adminConfig.adminRoles !== undefined
            ? [`admin_roles = ${JSON.stringify(adminConfig.adminRoles)}`]
            : []),
          ...(adminConfig.defaultBanReason !== undefined
            ? [`default_ban_reason = ${tomlString(adminConfig.defaultBanReason)}`]
            : []),
          ...(adminConfig.defaultBanExpiresIn !== undefined
            ? [`default_ban_expires_in = ${adminConfig.defaultBanExpiresIn}`]
            : []),
          ...(adminConfig.impersonationSessionDuration !== undefined
            ? [`impersonation_session_duration = ${adminConfig.impersonationSessionDuration}`]
            : []),
          ...(adminConfig.bannedUserMessage !== undefined
            ? [`banned_user_message = ${tomlString(adminConfig.bannedUserMessage)}`]
            : []),
          `allow_impersonating_admins = ${adminConfig.allowImpersonatingAdmins ? "true" : "false"}`,
          `admin_user_ids = ${JSON.stringify(adminConfig.adminUserIds ?? [])}`,
          ...(adminConfig.statements !== undefined
            ? Object.entries(adminConfig.statements).flatMap(
                ([resource, actions]) => [
                  "",
                  "[[auth.admin.statements]]",
                  `resource = ${tomlString(resource)}`,
                  `actions = ${JSON.stringify(actions)}`,
                ],
              )
            : []),
          ...(adminConfig.roles !== undefined
            ? Object.entries(adminConfig.roles).flatMap(
                ([roleName, roleStatements]) =>
                  Object.entries(roleStatements).flatMap(
                    ([resource, actions]) => [
                      "",
                      "[[auth.admin.role_statements]]",
                      `role = ${tomlString(roleName)}`,
                      `resource = ${tomlString(resource)}`,
                      `actions = ${JSON.stringify(actions)}`,
                    ],
                  ),
              )
            : []),
        ]
      : []),
    ...(anonymousConfig !== undefined
      ? [
          "",
          "[auth.anonymous]",
          "enabled = true",
          ...(anonymousConfig.emailDomainName !== undefined
            ? [`email_domain_name = ${tomlString(anonymousConfig.emailDomainName)}`]
            : []),
          `disable_delete_anonymous_user = ${anonymousConfig.disableDeleteAnonymousUser ? "true" : "false"}`,
          `generate_name_kind = ${tomlString(anonymousConfig.generateName?.kind ?? "default")}`,
          ...(anonymousConfig.generateName?.value !== undefined
            ? [`generate_name_value = ${tomlString(anonymousConfig.generateName.value)}`]
            : []),
          `generate_random_email_kind = ${tomlString(anonymousConfig.generateRandomEmail?.kind ?? "default")}`,
          ...(anonymousConfig.generateRandomEmail?.value !== undefined
            ? [`generate_random_email_value = ${tomlString(anonymousConfig.generateRandomEmail.value)}`]
            : []),
          ...(anonymousConfig.generateRandomEmail?.domain !== undefined
            ? [`generate_random_email_domain = ${tomlString(anonymousConfig.generateRandomEmail.domain)}`]
            : []),
          `on_link_account_effects = ${JSON.stringify(
            includeProbeFixtures && anonymousConfig.onLinkAccount !== undefined
              ? [anonymousConfig.onLinkAccount]
              : [],
          )}`,
        ]
      : []),
    ...(emailOtpConfig !== undefined
      ? [
          "",
          "[auth.email_otp]",
          "enabled = true",
          ...(emailOtpConfig.otpLength !== undefined
            ? [`otp_length = ${emailOtpConfig.otpLength}`]
            : []),
          ...(emailOtpConfig.expiresIn !== undefined
            ? [`expires_in = ${emailOtpConfig.expiresIn}`]
            : []),
          `generate_kind = ${tomlString(emailOtpConfig.generateOTP?.kind ?? "default")}`,
          ...(emailOtpConfig.generateOTP?.value !== undefined
            ? [`generate_value = ${tomlString(emailOtpConfig.generateOTP.value)}`]
            : []),
          `send_verification_on_sign_up = ${emailOtpConfig.sendVerificationOnSignUp ? "true" : "false"}`,
          `disable_sign_up = ${emailOtpConfig.disableSignUp ? "true" : "false"}`,
          ...(emailOtpConfig.allowedAttempts !== undefined
            ? [`allowed_attempts = ${emailOtpConfig.allowedAttempts}`]
            : []),
          `store_otp = ${tomlString(emailOtpConfig.storeOTP ?? "plain")}`,
          `resend_strategy = ${tomlString(emailOtpConfig.resendStrategy ?? "rotate")}`,
          `change_email_enabled = ${emailOtpConfig.changeEmail?.enabled ? "true" : "false"}`,
          `change_email_verify_current_email = ${emailOtpConfig.changeEmail?.verifyCurrentEmail ? "true" : "false"}`,
          `override_default_email_verification = ${emailOtpConfig.overrideDefaultEmailVerification ? "true" : "false"}`,
          ...(emailOtpConfig.rateLimit?.window !== undefined
            ? [`rate_limit_window = ${emailOtpConfig.rateLimit.window}`]
            : []),
          ...(emailOtpConfig.rateLimit?.max !== undefined
            ? [`rate_limit_max = ${emailOtpConfig.rateLimit.max}`]
            : []),
          `send_otp_configured = ${emailOtpConfig.sendVerificationOTP !== undefined ? "true" : "false"}`,
          `send_otp_template = ${tomlString(emailOtpConfig.sendVerificationOTP?.template ?? "")}`,
          `send_otp_effects = ${JSON.stringify(
            includeProbeFixtures &&
              emailOtpConfig.sendVerificationOTP?.effect !== undefined
              ? [emailOtpConfig.sendVerificationOTP.effect]
              : [],
          )}`,
        ]
      : []),
    ...(phoneNumberConfig !== undefined
      ? [
          "",
          "[auth.phone_number]",
          "enabled = true",
          ...(phoneNumberConfig.otpLength !== undefined
            ? [`otp_length = ${phoneNumberConfig.otpLength}`]
            : []),
          ...(phoneNumberConfig.expiresIn !== undefined
            ? [`expires_in = ${phoneNumberConfig.expiresIn}`]
            : []),
          ...(phoneNumberConfig.allowedAttempts !== undefined
            ? [`allowed_attempts = ${phoneNumberConfig.allowedAttempts}`]
            : []),
          `send_otp_configured = ${phoneNumberConfig.sendOTP !== undefined ? "true" : "false"}`,
          `send_otp_template = ${tomlString(phoneNumberConfig.sendOTP?.template ?? "")}`,
          `send_otp_effects = ${JSON.stringify(
            includeProbeFixtures && phoneNumberConfig.sendOTP?.effect !== undefined
              ? [phoneNumberConfig.sendOTP.effect]
              : [],
          )}`,
          `send_password_reset_configured = ${phoneNumberConfig.sendPasswordResetOTP !== undefined ? "true" : "false"}`,
          `send_password_reset_template = ${tomlString(phoneNumberConfig.sendPasswordResetOTP?.template ?? "")}`,
          `send_password_reset_effects = ${JSON.stringify(
            includeProbeFixtures &&
              phoneNumberConfig.sendPasswordResetOTP?.effect !== undefined
              ? [phoneNumberConfig.sendPasswordResetOTP.effect]
              : [],
          )}`,
          `validator_kind = ${tomlString(phoneNumberConfig.phoneNumberValidator?.kind ?? "any")}`,
          ...(phoneNumberConfig.phoneNumberValidator?.value !== undefined
            ? [`validator_value = ${tomlString(phoneNumberConfig.phoneNumberValidator.value)}`]
            : []),
          `require_verification = ${phoneNumberConfig.requireVerification ? "true" : "false"}`,
          `sign_up_on_verification = ${phoneNumberConfig.signUpOnVerification !== undefined ? "true" : "false"}`,
          ...(phoneNumberConfig.signUpOnVerification !== undefined
            ? [
                `temp_email_kind = ${tomlString(phoneNumberConfig.signUpOnVerification.getTempEmail.kind)}`,
                ...(phoneNumberConfig.signUpOnVerification.getTempEmail.value !== undefined
                  ? [`temp_email_value = ${tomlString(phoneNumberConfig.signUpOnVerification.getTempEmail.value)}`]
                  : []),
                `temp_name_kind = ${tomlString(phoneNumberConfig.signUpOnVerification.getTempName?.kind ?? "default")}`,
                ...(phoneNumberConfig.signUpOnVerification.getTempName?.value !== undefined
                  ? [`temp_name_value = ${tomlString(phoneNumberConfig.signUpOnVerification.getTempName.value)}`]
                  : []),
              ]
            : []),
          `verify_otp_mode = ${tomlString(phoneNumberConfig.verifyOTP?.kind ?? "default")}`,
          ...(phoneNumberConfig.verifyOTP?.value !== undefined
            ? [`verify_otp_value = ${tomlString(phoneNumberConfig.verifyOTP.value)}`]
            : []),
          `callback_on_verification_effects = ${JSON.stringify(
            includeProbeFixtures && phoneNumberConfig.callbackOnVerification !== undefined
              ? [phoneNumberConfig.callbackOnVerification]
              : [],
          )}`,
        ]
      : []),
    ...(magicLinkConfig !== undefined
      ? [
          "",
          "[auth.magic_link]",
          "enabled = true",
          ...(magicLinkConfig.expiresIn !== undefined
            ? [`expires_in = ${magicLinkConfig.expiresIn}`]
            : []),
          ...(magicLinkConfig.allowedAttempts !== undefined
            ? [`allowed_attempts = ${magicLinkConfig.allowedAttempts}`]
            : []),
          `disable_sign_up = ${magicLinkConfig.disableSignUp ? "true" : "false"}`,
          ...(magicLinkConfig.rateLimit?.window !== undefined
            ? [`rate_limit_window = ${magicLinkConfig.rateLimit.window}`]
            : []),
          ...(magicLinkConfig.rateLimit?.max !== undefined
            ? [`rate_limit_max = ${magicLinkConfig.rateLimit.max}`]
            : []),
          `generate_kind = ${tomlString(magicLinkConfig.generateToken?.kind ?? "default")}`,
          ...(magicLinkConfig.generateToken?.value !== undefined
            ? [`generate_value = ${tomlString(magicLinkConfig.generateToken.value)}`]
            : []),
          `store_token = ${tomlString(magicLinkConfig.storeToken ?? "plain")}`,
          `send_magic_link_configured = ${magicLinkConfig.sendMagicLink !== undefined ? "true" : "false"}`,
          `send_magic_link_template = ${tomlString(magicLinkConfig.sendMagicLink?.template ?? "")}`,
          `send_magic_link_effects = ${JSON.stringify(
            includeProbeFixtures &&
              magicLinkConfig.sendMagicLink?.effect !== undefined
              ? [magicLinkConfig.sendMagicLink.effect]
              : [],
          )}`,
        ]
      : []),
    ...(multiSessionConfig !== undefined
      ? [
          "",
          "[auth.multi_session]",
          "enabled = true",
          `maximum_sessions = ${multiSessionConfig.maximumSessions}`,
        ]
      : []),
    ...(captchaConfig !== undefined
      ? [
          "",
          "[auth.captcha]",
          "enabled = true",
          `provider = ${tomlString(captchaConfig.provider)}`,
          ...(captchaConfig.secretKey !== undefined &&
          captchaConfig.secretKey.length > 0
            ? ['secret_key_env = "BLOOD_PROFILE_CAPTCHA_SECRET"']
            : []),
          ...(captchaConfig.endpoints !== undefined
            ? [`endpoints = ${JSON.stringify(captchaConfig.endpoints)}`]
            : []),
          ...(captchaConfig.siteVerifyURLEnv !== undefined
            ? [
                `site_verify_url_env = ${tomlString(captchaConfig.siteVerifyURLEnv)}`,
              ]
            : []),
          ...(captchaConfig.expectedAction !== undefined
            ? [`expected_action = ${tomlString(captchaConfig.expectedAction)}`]
            : []),
          ...(captchaConfig.allowedHostnames !== undefined
            ? [
                `allowed_hostnames = ${JSON.stringify(captchaConfig.allowedHostnames)}`,
              ]
            : []),
          ...(captchaConfig.minScore !== undefined
            ? [`min_score = ${captchaConfig.minScore}`]
            : []),
          ...(captchaConfig.siteKey !== undefined
            ? [`site_key = ${tomlString(captchaConfig.siteKey)}`]
            : []),
          ...(captchaConfig.timeoutMs !== undefined
            ? [`timeout_ms = ${captchaConfig.timeoutMs}`]
            : []),
          ...(captchaConfig.botId !== undefined
            ? [
                ...(captchaConfig.botId.endpointEnv !== undefined
                  ? [
                      `botid_endpoint_env = ${tomlString(captchaConfig.botId.endpointEnv)}`,
                    ]
                  : []),
                ...(captchaConfig.botId.tokenEnv !== undefined
                  ? [
                      `botid_token_env = ${tomlString(captchaConfig.botId.tokenEnv)}`,
                    ]
                  : []),
                `botid_validation = ${tomlString(captchaConfig.botId.validation ?? "default")}`,
                ...(captchaConfig.botId.verifiedBotName !== undefined
                  ? [
                      `botid_verified_bot_name = ${tomlString(captchaConfig.botId.verifiedBotName)}`,
                    ]
                  : []),
                ...(captchaConfig.botId.verifiedBotCategory !== undefined
                  ? [
                      `botid_verified_bot_category = ${tomlString(captchaConfig.botId.verifiedBotCategory)}`,
                    ]
                  : []),
              ]
            : []),
        ]
      : []),
    ...(hibpConfig !== undefined
      ? [
          "",
          "[auth.haveibeenpwned]",
          `enabled = ${hibpConfig.enabled !== false ? "true" : "false"}`,
          ...(hibpConfig.customPasswordCompromisedMessage !== undefined
            ? [
                `custom_password_compromised_message = ${tomlString(
                  hibpConfig.customPasswordCompromisedMessage,
                )}`,
              ]
            : []),
          ...(hibpConfig.paths !== undefined
            ? [`paths = ${JSON.stringify(hibpConfig.paths)}`]
            : []),
          ...(hibpConfig.endpointEnv !== undefined
            ? [`endpoint_env = ${tomlString(hibpConfig.endpointEnv)}`]
            : []),
          ...(hibpConfig.timeoutMs !== undefined
            ? [`timeout_ms = ${hibpConfig.timeoutMs}`]
            : []),
        ]
      : []),
    ...(lastLoginMethodConfig !== undefined
      ? (() => {
          const policy = lastLoginMethodConfig.beforeStoreCookie;
          return [
            "",
            "[auth.last_login_method]",
            "enabled = true",
            `cookie_name = ${tomlString(lastLoginMethodConfig.cookieName)}`,
            `max_age = ${lastLoginMethodConfig.maxAge}`,
            `store_in_database = ${lastLoginMethodConfig.storeInDatabase ? "true" : "false"}`,
            `field_column = ${tomlString(lastLoginMethodConfig.schema?.user?.lastLoginMethod ?? "lastLoginMethod")}`,
            `before_store_cookie_mode = ${tomlString(policy.mode)}`,
            `before_store_cookie_methods = ${JSON.stringify(policy.mode === "allow_methods" || policy.mode === "deny_methods" ? policy.methods : [])}`,
            ...lastLoginMethodConfig.customResolveMethod.flatMap((rule) => [
              "",
              "[[auth.last_login_method.resolver_rules]]",
              `match = ${tomlString(rule.match)}`,
              `value = ${tomlString(rule.value)}`,
              `method = ${tomlString(rule.method)}`,
            ]),
          ];
        })()
      : []),
    ...(customSessionConfig !== undefined && customSessionConfig.enabled
      ? [
          "",
          "[auth.custom_session]",
          "enabled = true",
          `mutate_list_device_sessions = ${customSessionConfig.shouldMutateListDeviceSessionsEndpoint ? "true" : "false"}`,
          `include_user = ${customSessionConfig.includeUser ? "true" : "false"}`,
          `include_session = ${customSessionConfig.includeSession ? "true" : "false"}`,
          ...customSessionConfig.fields.flatMap((field) => [
            "",
            "[[auth.custom_session.fields]]",
            `name = ${tomlString(field.name)}`,
            `source = ${tomlString(field.source)}`,
          ]),
        ]
      : []),
    ...(usernameConfig !== undefined
      ? (() => {
          const usernameNorm = resolvedUsernameNormalization(
            usernameConfig.usernameNormalization,
            "lowercase",
          );
          const displayNorm = resolvedUsernameNormalization(
            usernameConfig.displayUsernameNormalization,
            "none",
          );
          const renderNormScalars = (
            prefix: string,
            norm: typeof usernameNorm,
          ): string[] => [
            `${prefix}_normalization_kind = ${tomlString(norm.kind)}`,
            `${prefix}_normalization_lowercase = ${norm.lowercase ? "true" : "false"}`,
            `${prefix}_normalization_remove_chars = ${tomlString(norm.removeChars)}`,
          ];
          const renderNormReplacements = (
            prefix: string,
            norm: typeof usernameNorm,
          ): string[] =>
            norm.replacements.flatMap((entry) => [
              "",
              `[[auth.username.${prefix}_normalization_replacements]]`,
              `from = ${tomlString(entry.from)}`,
              `to = ${tomlString(entry.to)}`,
            ]);
          const usernameValidator = usernameConfig.usernameValidator;
          const displayValidator = usernameConfig.displayUsernameValidator;
          return [
            "",
            "[auth.username]",
            "enabled = true",
            `min_username_length = ${usernameConfig.minUsernameLength ?? 3}`,
            `max_username_length = ${usernameConfig.maxUsernameLength ?? 30}`,
            `username_validator_kind = ${tomlString(usernameValidator?.kind ?? "default")}`,
            ...(usernameValidator?.value !== undefined
              ? [`username_validator_value = ${tomlString(usernameValidator.value)}`]
              : []),
            `display_username_validator_kind = ${tomlString(displayValidator?.kind ?? "none")}`,
            ...(displayValidator?.value !== undefined
              ? [`display_username_validator_value = ${tomlString(displayValidator.value)}`]
              : []),
            ...renderNormScalars("username", usernameNorm),
            ...renderNormScalars("display_username", displayNorm),
            `username_validation_order = ${tomlString(usernameConfig.validationOrder?.username ?? "pre-normalization")}`,
            `display_username_validation_order = ${tomlString(usernameConfig.validationOrder?.displayUsername ?? "pre-normalization")}`,
            `immutable_username = ${usernameConfig.immutableUsername ? "true" : "false"}`,
            `display_username = ${usernameConfig.displayUsername === false ? "false" : "true"}`,
            ...renderNormReplacements("username", usernameNorm),
            ...renderNormReplacements("display_username", displayNorm),
          ];
        })()
      : []),
    ...(accountOptions.validateUserInfo !== null
      ? [
          "",
          "[auth.user.validate_user_info]",
          `action = ${tomlString(accountOptions.validateUserInfo.action)}`,
          `method = ${tomlString(accountOptions.validateUserInfo.method)}`,
          `provider_id = ${tomlString(accountOptions.validateUserInfo.providerId)}`,
          `error_code = ${tomlString(accountOptions.validateUserInfo.errorCode)}`,
          `error_description = ${tomlString(accountOptions.validateUserInfo.errorDescription)}`,
          `throw_message = ${tomlString(accountOptions.validateUserInfo.throwMessage)}`,
        ]
      : []),
    "",
    "[auth.cookies]",
    `session_token_name = ${JSON.stringify(cookieSettings.sessionTokenName)}`,
    `session_data_name = ${JSON.stringify(cookieSettings.sessionDataName)}`,
    `account_data_name = ${JSON.stringify(cookieSettings.accountDataName)}`,
    `dont_remember_name = ${JSON.stringify(cookieSettings.dontRememberName)}`,
    `state_name = ${JSON.stringify(cookieSettings.stateName)}`,
    `oauth_state_name = ${JSON.stringify(cookieSettings.oauthStateName)}`,
    `oauth_popup_name = ${JSON.stringify(cookieSettings.popupName)}`,
    `secure_prefix = ${JSON.stringify(cookieSettings.securePrefix)}`,
    ...cookieAttributeLines(cookieSettings.sessionToken, "session_token"),
    ...cookieAttributeLines(cookieSettings.sessionData, "session_data"),
    ...cookieAttributeLines(cookieSettings.accountData, "account_data"),
    ...cookieAttributeLines(cookieSettings.dontRemember, "dont_remember"),
    ...cookieAttributeLines(cookieSettings.state, "state"),
    ...cookieAttributeLines(cookieSettings.oauthState, "oauth_state"),
    ...cookieAttributeLines(cookieSettings.popup, "oauth_popup"),
    "",
    "[auth.email_password]",
    `auto_sign_in = ${emailPassword.autoSignIn ? "true" : "false"}`,
    `min_password_length = ${emailPassword.minPasswordLength}`,
    `max_password_length = ${emailPassword.maxPasswordLength}`,
    `disable_sign_up = ${emailPassword.disableSignUp ? "true" : "false"}`,
    `require_email_verification = ${emailPassword.requireEmailVerification ? "true" : "false"}`,
    `send_reset_password = ${emailPassword.sendResetPassword ? "true" : "false"}`,
    `reset_password_template = ${tomlString(emailPassword.resetPasswordTemplate)}`,
    `reset_password_effects = ${JSON.stringify(emailPasswordOut.resetPasswordEffects)}`,
    `reset_password_token_expires_in = ${emailPassword.resetPasswordTokenExpiresIn}`,
    `revoke_sessions_on_password_reset = ${emailPassword.revokeSessionsOnPasswordReset ? "true" : "false"}`,
    `on_password_reset_effects = ${JSON.stringify(emailPasswordOut.onPasswordResetEffects)}`,
    "",
    "[auth.email_verification]",
    `enabled = ${emailVerification.enabled ? "true" : "false"}`,
    `expires_in = ${emailVerification.expiresIn}`,
    ...(emailVerification.sendOnSignUp !== undefined
      ? [`send_on_sign_up = ${emailVerification.sendOnSignUp ? "true" : "false"}`]
      : []),
    `send_on_sign_in = ${emailVerification.sendOnSignIn ? "true" : "false"}`,
    `auto_sign_in_after_verification = ${emailVerification.autoSignInAfterVerification ? "true" : "false"}`,
    `send_verification_email = ${emailVerification.sendVerificationEmail ? "true" : "false"}`,
    `send_verification_template = ${tomlString(emailVerification.template)}`,
    `verification_effects = ${JSON.stringify(emailVerificationOut.effects)}`,
    `before_hook_effects = ${JSON.stringify(emailVerificationOut.beforeEffects)}`,
    `after_hook_effects = ${JSON.stringify(emailVerificationOut.afterEffects)}`,
    "",
    "[auth.change_email]",
    `enabled = ${changeEmail.enabled ? "true" : "false"}`,
    `update_email_without_verification = ${changeEmail.updateWithoutVerification ? "true" : "false"}`,
    `send_change_email_confirmation = ${changeEmail.sendConfirmation ? "true" : "false"}`,
    `confirmation_template = ${tomlString(changeEmail.template)}`,
    `confirmation_effects = ${JSON.stringify(changeEmailOut.effects)}`,
    "",
    "[auth.user_delete]",
    `enabled = ${userDelete.enabled ? "true" : "false"}`,
    `delete_token_expires_in = ${userDelete.deleteTokenExpiresIn}`,
    `send_delete_account_verification = ${userDelete.sendVerification ? "true" : "false"}`,
    `template = ${tomlString(userDelete.template)}`,
    `effects = ${JSON.stringify(userDeleteOut.effects)}`,
    ...userDeleteOut.beforeHooks.flatMap((hook) => [
      "",
      "[[auth.user_delete.before_hooks]]",
      `name = ${tomlString(hook.name)}`,
      ...(hook.vetoValue !== undefined
        ? [`veto_value = ${tomlString(hook.vetoValue)}`]
        : []),
    ]),
    ...userDeleteOut.afterHooks.flatMap((hook) => [
      "",
      "[[auth.user_delete.after_hooks]]",
      `name = ${tomlString(hook.name)}`,
      ...(hook.vetoValue !== undefined
        ? [`veto_value = ${tomlString(hook.vetoValue)}`]
        : []),
    ]),
    "",
    "[auth.on_api_error]",
    `error_url = ${tomlString(onApiError.errorURL ?? "")}`,
    `production = ${onApiError.production ? "true" : "false"}`,
    ...(onApiError.customize !== undefined
      ? (() => {
          const lines = ["", "[auth.on_api_error.customize_default_error_page]"];
          for (const flag of [
            "disableTitleBorder",
            "disableCornerDecorations",
            "disableBackgroundGrid",
          ] as const) {
            if (onApiError.customize![flag] !== undefined) {
              const tomlKey = flag.replace(/[A-Z]/g, (ch) => `_${ch.toLowerCase()}`);
              lines.push(`${tomlKey} = ${onApiError.customize![flag] ? "true" : "false"}`);
            }
          }
          const sections: Array<[string, Record<string, string>]> = [
            [
              "colors",
              {
                background: "background",
                foreground: "foreground",
                primary: "primary",
                primaryForeground: "primary_foreground",
                mutedForeground: "muted_foreground",
                border: "border",
                destructive: "destructive",
                titleBorder: "title_border",
                titleColor: "title_color",
                gridColor: "grid_color",
                cardBackground: "card_background",
                cornerBorder: "corner_border",
              },
            ],
            [
              "size",
              {
                radiusSm: "radius_sm",
                radiusMd: "radius_md",
                radiusLg: "radius_lg",
                textSm: "text_sm",
                text2xl: "text_2xl",
                text4xl: "text_4xl",
                text6xl: "text_6xl",
              },
            ],
            [
              "font",
              { defaultFamily: "default_family", monoFamily: "mono_family" },
            ],
          ];
          for (const [section, mapping] of sections) {
            const values = onApiError.customize![section];
            if (values === undefined) continue;
            const record = values as Record<string, string>;
            if (Object.keys(record).length === 0) continue;
            lines.push("", `[auth.on_api_error.customize_default_error_page.${section}]`);
            for (const [key, value] of Object.entries(record)) {
              lines.push(`${mapping[key]} = ${tomlString(value)}`);
            }
          }
          return lines;
        })()
      : []),
    "",
    ...(verificationHookLines.length > 0
      ? ["", "[auth.verification_hooks]", ...verificationHookLines]
      : []),
    ...(identityAfterCreateHooks.length > 0
      ? [
          "",
          "[auth.identity_hooks]",
          `after_create = ${JSON.stringify(identityAfterCreateHooks)}`,
        ]
      : []),
    "",
    "[auth.verification]",
    `store_in_database = ${verification.storeInDatabase ? "true" : "false"}`,
    `disable_cleanup = ${verification.disableCleanup ? "true" : "false"}`,
    `identifier_mode = ${tomlString(verification.storeIdentifier.default.mode)}`,
    `identifier_salt = ${tomlString(verification.storeIdentifier.default.salt)}`,
    ...verification.storeIdentifier.overrides.flatMap((entry) => [
      "",
      "[[auth.verification.identifier_overrides]]",
      `prefix = ${tomlString(entry.prefix)}`,
      `mode = ${tomlString(entry.identifier.mode)}`,
      `salt = ${tomlString(entry.identifier.salt)}`,
    ]),
    ...(delivery !== undefined
      ? [
          "",
          "[auth.delivery]",
          `allow_private_ips = ${delivery.allowPrivateIps === true ? "true" : "false"}`,
          ...(delivery.trustRootsEnv !== undefined
            ? [`trust_roots_env = ${tomlString(delivery.trustRootsEnv)}`]
            : []),
          ...(delivery.email !== undefined
            ? [
                "",
                "[auth.delivery.email]",
                `url_env = ${tomlString(delivery.email.urlEnv)}`,
                `token_env = ${tomlString(delivery.email.tokenEnv)}`,
                ...(delivery.email.timeoutMs !== undefined
                  ? [`timeout_ms = ${delivery.email.timeoutMs}`]
                  : []),
                ...(delivery.email.maxResponseBytes !== undefined
                  ? [`max_response_bytes = ${delivery.email.maxResponseBytes}`]
                  : []),
              ]
            : []),
          ...(delivery.sms !== undefined
            ? [
                "",
                "[auth.delivery.sms]",
                `url_env = ${tomlString(delivery.sms.urlEnv)}`,
                `token_env = ${tomlString(delivery.sms.tokenEnv)}`,
                ...(delivery.sms.timeoutMs !== undefined
                  ? [`timeout_ms = ${delivery.sms.timeoutMs}`]
                  : []),
                ...(delivery.sms.maxResponseBytes !== undefined
                  ? [`max_response_bytes = ${delivery.sms.maxResponseBytes}`]
                  : []),
              ]
            : []),
          ...delivery.templates.flatMap((template) => [
            "",
            "[[auth.delivery.templates]]",
            `name = ${tomlString(template.name)}`,
            `channel = ${tomlString(template.channel)}`,
            `body = ${tomlString(template.body)}`,
            `link = ${tomlString(template.link)}`,
          ]),
          ...deliveryFixturesOut.flatMap((fixture) => [
            "",
            "[[auth.delivery.effects]]",
            `name = ${tomlString(fixture.name)}`,
            `channel = ${tomlString(fixture.channel)}`,
            `template = ${tomlString(fixture.template)}`,
          ]),
        ]
      : []),
    "",
  ].join("\n");
}

/// Render the matched host TOML without spawning processes. Contains only
/// environment variable references and non-secret policy settings.
export function renderBloodHostConfig(
  profile: Profile,
  options?: { includeProbeFixtures?: boolean },
): string {
  return hostConfigToml(profile, options?.includeProbeFixtures ?? true);
}

function spawnProcess(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  withStdin: boolean,
  redact: (text: string) => string,
): SpawnedProcess {
  const child = spawn(binary, [...args], {
    cwd: REPO_ROOT,
    env,
    stdio: withStdin ? ["pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe"],
  });
  let stderrText = "";
  let stdoutBuffer = "";
  let exited = false;
  let exitValue: ExitInfo = { code: null, signal: null };
  let resolveExit!: (info: ExitInfo) => void;
  const exitPromise = new Promise<ExitInfo>((resolveExitPromise) => {
    resolveExit = resolveExitPromise;
  });
  const listeners = new Set<(value: unknown) => void>();

  const markExited = (code: number | null, signal: NodeJS.Signals | null): void => {
    if (exited) return;
    exited = true;
    exitValue = { code, signal };
    resolveExit(exitValue);
    for (const listener of [...listeners]) {
      listener({ kind: "__exit__", code, signal });
    }
  };

  child.once("error", (error) => {
    stderrText = `${stderrText}\nprocess error: ${error.message}`.slice(-8192);
    markExited(null, null);
  });
  child.stdin?.on("error", () => {});
  child.once("exit", (code, signal) => markExited(code, signal));
  child.stderr?.on("data", (chunk: Buffer) => {
    stderrText = `${stderrText}${chunk.toString("utf8")}`.slice(-8192);
  });
  child.stdout?.on("data", (chunk: Buffer) => {
    stdoutBuffer += chunk.toString("utf8");
    let newline = stdoutBuffer.indexOf("\n");
    while (newline >= 0) {
      const line = stdoutBuffer.slice(0, newline).trim();
      stdoutBuffer = stdoutBuffer.slice(newline + 1);
      newline = stdoutBuffer.indexOf("\n");
      if (!line) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        continue;
      }
      for (const listener of [...listeners]) {
        listener(parsed);
      }
    }
  });

  const onMessage = (listener: (value: unknown) => void): (() => void) => {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  };

  const exitDiagnostic = (): string => {
    const detail = [
      exitValue.code !== null ? `code ${exitValue.code}` : null,
      exitValue.signal ? `signal ${exitValue.signal}` : null,
    ]
      .filter((part): part is string => part !== null)
      .join(", ");
    const stderr = redact(stderrText.trim());
    return `Blood host exited (${detail || "unknown"})${stderr ? `: ${stderr}` : ""}`;
  };

  return {
    child,
    async writeLine(line: string): Promise<void> {
      if (exited) throw new Error("Blood host is closed");
      const stdin = child.stdin;
      if (!stdin) throw new Error("Blood host has no stdin channel");
      await new Promise<void>((resolveWrite, rejectWrite) => {
        stdin.write(`${line}\n`, (error) => {
          if (error) {
            rejectWrite(new Error(redact(error.message)));
            return;
          }
          resolveWrite();
        });
      });
    },
    waitForReady(timeoutMs: number): Promise<ReadyMessage> {
      return new Promise<ReadyMessage>((resolveReady, rejectReady) => {
        if (exited) {
          rejectReady(new Error(exitDiagnostic()));
          return;
        }
        let settled = false;
        let unsubscribe: () => void = () => {};
        const finish = (): void => {
          settled = true;
          clearTimeout(timer);
          unsubscribe();
        };
        const timer = setTimeout(() => {
          if (settled) return;
          finish();
          rejectReady(new Error("Timed out waiting for Blood host readiness"));
        }, timeoutMs);
        unsubscribe = onMessage((value) => {
          if (settled || !isRecord(value)) return;
          if (
            value.kind === "ready" &&
            typeof value.url === "string" &&
            typeof value.readyUrl === "string"
          ) {
            finish();
            resolveReady({
              kind: "ready",
              url: value.url,
              readyUrl: value.readyUrl,
            });
            return;
          }
          if (value.kind === "__exit__") {
            finish();
            rejectReady(new Error(exitDiagnostic()));
          }
        });
      });
    },
    onMessage,
    stderr(): string {
      return stderrText;
    },
    isExited(): boolean {
      return exited;
    },
    exitInfo(): Promise<ExitInfo> {
      return exitPromise;
    },
  };
}

function parseLoopbackOrigin(
  value: string,
  label: string,
  allowPath = false,
): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${label} is malformed`);
  }
  if (
    url.protocol !== "http:" ||
    url.hostname !== "127.0.0.1" ||
    !url.port ||
    url.username ||
    url.password ||
    (!allowPath && url.pathname !== "/") ||
    url.search ||
    url.hash
  ) {
    throw new Error(`${label} must be a loopback HTTP origin`);
  }
  return url;
}

async function waitForReadiness(
  readyUrl: string,
  timeoutMs: number,
  redact: (text: string) => string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastStatus = 0;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(readyUrl, { redirect: "manual" });
      lastStatus = response.status;
      if (response.status === 200) {
        const body = (await response.json()) as { ready?: boolean };
        if (body.ready === true) return;
      } else {
        await response.text();
      }
    } catch {
      // The listener may not be accepting yet; retry until the deadline.
    }
    await delay(10);
  }
  throw new Error(
    redact(
      `Timed out waiting for Blood host readiness (last status ${lastStatus})`,
    ),
  );
}

async function terminateProcess(process: SpawnedProcess): Promise<void> {
  if (process.isExited()) return;
  process.child.kill("SIGTERM");
  const stopped = await Promise.race([
    process.exitInfo().then(() => true),
    delay(3000).then(() => false),
  ]);
  if (!stopped) {
    process.child.kill("SIGKILL");
    await process.exitInfo();
  }
}

export async function startBlood(
  mode: BloodHostMode,
  profile: Profile,
  url: string,
): Promise<Peer> {
  if (mode !== "embedded" && mode !== "standalone") {
    throw new TypeError(`Unsupported Blood host mode: ${String(mode)}`);
  }
  assertLoopbackPostgresUrl(url, "Blood");
  const secrets = redactionSecrets(url, profile);
  const redact = (text: string): string => redactSecrets(text, secrets);
  const hosts = await ensureBloodHosts();
  await mkdir("/tmp/opencode", { recursive: true });
  const directory = await mkdtemp("/tmp/opencode/bloody-auth-host-");
  const configPath = join(directory, "config.toml");
  const standaloneConfigPath = join(directory, "standalone.toml");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NODE_ENV: profile.nodeEnv ?? "test",
    BETTER_AUTH_URL: profile.origin,
    DATABASE_URL: url,
    ...(profile.secondaryStorage !== undefined
      ? { REDIS_URL: profile.secondaryStorage.url }
      : {}),
  };
  if (
    profile.oauthProxy !== undefined &&
    profile.oauthProxy.enabled !== false &&
    profile.oauthProxy.secret !== undefined &&
    profile.oauthProxy.secretEnv === undefined
  ) {
    env.BLOOD_PROFILE_OAUTH_PROXY_SECRET = profile.oauthProxy.secret;
  }
  if (
    profile.captcha !== undefined &&
    typeof profile.captcha.secretKey === "string" &&
    profile.captcha.secretKey.length > 0
  ) {
    env.BLOOD_PROFILE_CAPTCHA_SECRET = profile.captcha.secretKey;
  } else {
    delete env.BLOOD_PROFILE_CAPTCHA_SECRET;
  }
  // Match the requested NODE_ENV mode; an inherited Vitest TEST flag would
  // otherwise force the development/test IP fallback in production profiles.
  delete env.TEST;
  const keys = parseSyntheticKeys(profile.keys, "Profile");
  if (keys.version !== undefined) {
    env.BETTER_AUTH_SECRETS = [
      `${keys.version}:${keys.secret}`,
      ...(keys.previous ?? []).map(
        (entry) => `${entry.version}:${entry.secret}`,
      ),
    ].join(",");
    if (keys.legacySecret !== undefined) {
      env.BETTER_AUTH_SECRET = keys.legacySecret;
    } else {
      delete env.BETTER_AUTH_SECRET;
    }
  } else {
    env.BETTER_AUTH_SECRET = keys.secret;
    delete env.BETTER_AUTH_SECRETS;
  }
  rewriteFixtureEnv(env);

  const processes: SpawnedProcess[] = [];
  const effectListeners = new Set<PeerEffectListener>();
  const pending = new Map<
    number,
    {
      resolve: (value: unknown) => void;
      reject: (error: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  let probe: SpawnedProcess | null = null;
  let publicHost: SpawnedProcess | null = null;
  let nextId = 1;
  let closed = false;
  let closePromise: Promise<void> | null = null;
  let peerRef: Peer | null = null;

  const rejectPending = (error: Error): void => {
    for (const [id, entry] of pending) {
      clearTimeout(entry.timer);
      entry.reject(error);
      pending.delete(id);
    }
  };

  const attachProbeMessages = (process: SpawnedProcess): void => {
    process.onMessage((message) => {
      if (!isRecord(message)) return;
      if (message.kind === "__exit__") {
        const error = redactError(
          new Error("Blood probe host exited"),
          secrets,
        );
        rejectPending(error);
        return;
      }
      if (message.kind === "effect") {
        const event = parsePeerEffectEvent(message.effect);
        if (event) {
          for (const listener of [...effectListeners]) listener(event);
        }
        return;
      }
      if (message.kind === "result" && typeof message.id === "number") {
        const entry = pending.get(message.id);
        if (!entry) return;
        clearTimeout(entry.timer);
        pending.delete(message.id);
        if (message.ok === true) {
          entry.resolve(message.value === undefined ? null : message.value);
          return;
        }
        const errorRecord = isRecord(message.error) ? message.error : {};
        const error = new Error(
          redact(
            typeof errorRecord.message === "string"
              ? errorRecord.message
              : "Blood direct call failed",
          ),
        );
        if (typeof errorRecord.name === "string") {
          error.name = redact(errorRecord.name);
        }
        entry.reject(error);
      }
    });
  };

  const cleanupProcesses = async (): Promise<void> => {
    const cleanupErrors: unknown[] = [];
    if (probe && !probe.isExited()) {
      try {
        await probe.writeLine(JSON.stringify({ kind: "shutdown" }));
      } catch {
        // The channel may already be closed.
      }
      const stopped = await Promise.race([
        probe.exitInfo().then(() => true),
        delay(SHUTDOWN_GRACE_MS).then(() => false),
      ]);
      if (!stopped) {
        try {
          await terminateProcess(probe);
        } catch (error) {
          cleanupErrors.push(error);
        }
      }
    }
    const termResults = await Promise.allSettled(
      [...processes].reverse().map((proc) => terminateProcess(proc)),
    );
    for (const result of termResults) {
      if (result.status === "rejected") {
        cleanupErrors.push(result.reason);
      }
    }
    try {
      await rm(directory, { recursive: true, force: true });
    } catch (error) {
      cleanupErrors.push(error);
    }
    if (cleanupErrors.length > 0) {
      const message = cleanupErrors
        .map((error) => (error instanceof Error ? error.message : String(error)))
        .join("; ");
      throw new Error(redact(message));
    }
  };

  let hostUrl = "";
  try {
    const fullToml = hostConfigToml(profile);
    await writeFile(configPath, fullToml, {
      encoding: "utf8",
      mode: 0o600,
    });
    if (mode === "standalone") {
      // The shipped standalone binary rejects probe-only hook/effect fixtures;
      // the probe sidecar still receives the full profile config (started
      // lazily on first direct() call so standalone pairings that never invoke
      // direct() avoid spawning a second Blood process and DB pool).
      await writeFile(standaloneConfigPath, hostConfigToml(profile, false), {
        encoding: "utf8",
        mode: 0o600,
      });
    }
    let sidecarStartPromise: Promise<SpawnedProcess> | null = null;
    const ensureStandaloneSidecar = async (): Promise<SpawnedProcess> => {
      if (closed) throw new Error("Blood peer is closed");
      if (probe && !probe.isExited()) return probe;
      if (!sidecarStartPromise) {
        sidecarStartPromise = (async () => {
          const spawned = spawnProcess(
            hosts.probe,
            ["sidecar", configPath],
            env,
            true,
            redact,
          );
          processes.push(spawned);
          await spawned.waitForReady(READY_TIMEOUT_MS);
          attachProbeMessages(spawned);
          probe = spawned;
          return spawned;
        })().finally(() => {
          sidecarStartPromise = null;
        });
      }
      return await sidecarStartPromise;
    };
    if (mode === "embedded") {
      probe = spawnProcess(
        hosts.probe,
        ["serve", configPath],
        env,
        true,
        redact,
      );
      processes.push(probe);
      const ready = await probe.waitForReady(READY_TIMEOUT_MS);
      hostUrl = parseLoopbackOrigin(ready.url, "Blood public origin").origin;
      parseLoopbackOrigin(ready.readyUrl, "Blood readiness origin", true);
      attachProbeMessages(probe);
      await waitForReadiness(ready.readyUrl, READY_TIMEOUT_MS, redact);
    } else {
      publicHost = spawnProcess(
        hosts.server,
        ["serve", standaloneConfigPath],
        env,
        false,
        redact,
      );
      processes.push(publicHost);
      const serverReady = await publicHost.waitForReady(READY_TIMEOUT_MS);
      hostUrl = parseLoopbackOrigin(
        serverReady.url,
        "Blood public origin",
      ).origin;
      parseLoopbackOrigin(serverReady.readyUrl, "Blood readiness origin", true);
      await waitForReadiness(serverReady.readyUrl, READY_TIMEOUT_MS, redact);
    }
    const resolvedHost = publicHost;
    const peer: Peer = {
      url: hostUrl,
      async direct(operation, input) {
        if (typeof operation !== "string" || operation.length === 0) {
          throw new TypeError("direct operation must be a non-empty string");
        }
        if (typeof input !== "object" || input === null || Array.isArray(input)) {
          throw new TypeError("direct input must be an object");
        }
        if (closed) throw new Error("Blood peer is closed");
        const activeProbe =
          mode === "standalone" ? await ensureStandaloneSidecar() : probe;
        if (closed) throw new Error("Blood peer is closed");
        if (!activeProbe || activeProbe.isExited()) {
          throw new Error("Blood probe host is closed");
        }
        const id = nextId++;
        const payload = normalizeDirectInput(input);
        return await new Promise<unknown>((resolveDirect, rejectDirect) => {
          const timer = setTimeout(() => {
            pending.delete(id);
            const stderrTail = redact(activeProbe.stderr().trim());
            rejectDirect(
              new Error(
                `Direct operation timed out: ${operation} (mode=${mode}, exited=${activeProbe.isExited()}${stderrTail ? `, stderr=${stderrTail}` : ""})`,
              ),
            );
          }, DIRECT_TIMEOUT_MS);
          pending.set(id, {
            resolve: resolveDirect,
            reject: rejectDirect,
            timer,
          });
          void activeProbe
            .writeLine(
              JSON.stringify({
                kind: "direct",
                id,
                operation,
                input: payload,
              }),
            )
            .catch((error: unknown) => {
              clearTimeout(timer);
              pending.delete(id);
              rejectDirect(
                error instanceof Error
                  ? new Error(redact(error.message))
                  : new Error(redact(String(error))),
              );
            });
        });
      },
      onEffect(listener) {
        if (typeof listener !== "function") {
          throw new TypeError("effect listener must be a function");
        }
        effectListeners.add(listener);
        return () => {
          effectListeners.delete(listener);
        };
      },
      async close() {
        if (closePromise) return closePromise;
        closePromise = (async () => {
          closed = true;
          effectListeners.clear();
          rejectPending(new Error("Blood peer is closed"));
          if (sidecarStartPromise) {
            await sidecarStartPromise.catch(() => {});
          }
          const resolvedProbe = probe;
          const stopTasks: Array<Promise<void>> = [];
          if (resolvedProbe && !resolvedProbe.isExited()) {
            stopTasks.push(
              (async () => {
                try {
                  await resolvedProbe.writeLine(
                    JSON.stringify({ kind: "shutdown" }),
                  );
                } catch {
                  // The channel may already be closed.
                }
                const stopped = await Promise.race([
                  resolvedProbe.exitInfo().then(() => true),
                  delay(SHUTDOWN_GRACE_MS).then(() => false),
                ]);
                if (!stopped) {
                  await terminateProcess(resolvedProbe);
                }
              })(),
            );
          }
          if (resolvedHost && !resolvedHost.isExited()) {
            stopTasks.push(
              (async () => {
                resolvedHost.child.kill("SIGTERM");
                const stopped = await Promise.race([
                  resolvedHost.exitInfo().then(() => true),
                  delay(SHUTDOWN_GRACE_MS).then(() => false),
                ]);
                if (!stopped) {
                  await terminateProcess(resolvedHost);
                }
              })(),
            );
          }
          await Promise.all(stopTasks);
          await Promise.all(
            [...processes].reverse().map((proc) => terminateProcess(proc)),
          );
          await rm(directory, { recursive: true, force: true });
          if (peerRef) livePeers.delete(peerRef);
        })();
        return closePromise;
      },
    };
    peerRef = peer;
    livePeers.add(peer);
    currentResourceOwner()?.peers.add(peer);
    return peer;
  } catch (error) {
    rejectPending(redactError(error, secrets));
    await cleanupProcesses().catch(() => {});
    throw redactError(error, secrets);
  }
}

export { ensureBloodHosts };
