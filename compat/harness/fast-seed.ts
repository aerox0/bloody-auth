import { createHmac, randomBytes, randomUUID, scryptSync } from "node:crypto";
import { pairForSide, type Pair, type Side } from "./pair.js";
import type { SideClient } from "./proxy.js";
import { parseSyntheticKeys, type Profile } from "./profile.js";

// Shared default password for non-password feature test setup so real RFC 7914
// scrypt(N=16384, r=16, p=1, dkLen=64) runs once per worker process and is
// reused across throwaway setup users while preserving 100% real scrypt hashes
// in PostgreSQL (zero production code or security weakening).
export const FAST_TEST_PASSWORD = "Synthetic-Fast-Seed-Pass-1!";

const scryptHashCache = new Map<string, string>();

// Matches Better Auth's `@better-auth/utils/password` and Blood's
// `src/crypto/password.blood` wire format verbatim: `<32-hex-salt>:<128-hex-key>`
// using RFC 7914 scrypt(N=16384, r=16, p=1, dkLen=64) over NFKC-normalized password.
export function precomputedScryptHash(
  password: string = FAST_TEST_PASSWORD,
): string {
  const normalized = password.normalize("NFKC");
  const cached = scryptHashCache.get(normalized);
  if (cached !== undefined) return cached;
  const saltHex = randomBytes(16).toString("hex");
  const derived = scryptSync(normalized, saltHex, 64, {
    N: 16384,
    r: 16,
    p: 1,
    maxmem: 128 * 1024 * 1024,
  });
  const encoded = `${saltHex}:${derived.toString("hex")}`;
  scryptHashCache.set(normalized, encoded);
  return encoded;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function quoteIdent(ident: string): string {
  return `"${ident.replaceAll('"', '""')}"`;
}

function sessionCookieName(profile: Profile): string {
  const options = isRecord(profile.options) ? profile.options : {};
  const advanced = isRecord(options.advanced) ? options.advanced : {};
  const cookiePrefix =
    typeof advanced.cookiePrefix === "string" && advanced.cookiePrefix.length > 0
      ? advanced.cookiePrefix
      : "better-auth";
  const cookies = isRecord(advanced.cookies) ? advanced.cookies : {};
  const sessionTokenCfg = isRecord(cookies.session_token)
    ? cookies.session_token
    : {};
  const rawName =
    typeof sessionTokenCfg.name === "string" && sessionTokenCfg.name.length > 0
      ? sessionTokenCfg.name
      : `${cookiePrefix}.session_token`;
  const useSecureCookies =
    typeof advanced.useSecureCookies === "boolean"
      ? advanced.useSecureCookies
      : profile.origin.startsWith("https://");
  if (
    useSecureCookies &&
    !rawName.startsWith("__Secure-") &&
    !rawName.startsWith("__Host-")
  ) {
    return `__Secure-${rawName}`;
  }
  return rawName;
}

// Produces Better Auth's exact HMAC-SHA-256 signed session cookie header pair
// (`<cookieName>=<encodeURIComponent(token + "." + base64(hmac(secret, token)))>`).
export function signSessionCookie(profile: Profile, token: string): string {
  const secret = parseSyntheticKeys(profile.keys, profile.id).secret;
  const sig = createHmac("sha256", secret).update(token).digest("base64");
  const signed = `${token}.${sig}`;
  return `${sessionCookieName(profile)}=${encodeURIComponent(signed)}`;
}

function modelTableName(
  profile: Profile,
  model: "user" | "account" | "session",
): string {
  const options = isRecord(profile.options) ? profile.options : {};
  const cfg = isRecord(options[model]) ? options[model] : {};
  return typeof cfg.modelName === "string" && cfg.modelName.length > 0
    ? cfg.modelName
    : model;
}

function modelFieldName(
  profile: Profile,
  model: "user" | "account" | "session",
  logicalField: string,
): string {
  const options = isRecord(profile.options) ? profile.options : {};
  const cfg = isRecord(options[model]) ? options[model] : {};
  const fields: Record<string, unknown> = isRecord(cfg.fields) ? cfg.fields : {};
  const mapped = fields[logicalField];
  return typeof mapped === "string" && mapped.length > 0
    ? mapped
    : logicalField;
}

type IdStrategy = "text" | "uuid" | "serial" | "custom";

function idStrategyOf(profile: Profile): IdStrategy {
  const options = isRecord(profile.options) ? profile.options : {};
  const advanced = isRecord(options.advanced) ? options.advanced : {};
  const db = isRecord(advanced.database) ? advanced.database : {};
  const generateId = db.generateId;
  if (generateId === "uuid") return "uuid";
  if (generateId === "serial") return "serial";
  if (generateId !== undefined && generateId !== false) return "custom";
  return "text";
}

function generateSyntheticId(strategy: IdStrategy): string | null {
  if (strategy === "serial") return null;
  if (strategy === "uuid") return randomUUID();
  if (strategy === "custom") {
    throw new Error(
      "seedAuthenticatedUser does not support custom generateId fixtures; fall back to HTTP /sign-up/email",
    );
  }
  return randomBytes(16).toString("hex");
}

function collectAdditionalFieldDefaults(
  profile: Profile,
  model: "user" | "account" | "session",
): { entries: Array<[string, unknown]>; hasUnsatisfiedRequired: boolean } {
  const options = isRecord(profile.options) ? profile.options : {};
  const cfg = isRecord(options[model]) ? options[model] : {};
  const additional = isRecord(cfg.additionalFields) ? cfg.additionalFields : {};
  const entries: Array<[string, unknown]> = [];
  let hasUnsatisfiedRequired = false;
  for (const [key, rawField] of Object.entries(additional)) {
    if (!isRecord(rawField)) continue;
    const col =
      typeof rawField.fieldName === "string" && rawField.fieldName.length > 0
        ? rawField.fieldName
        : key;
    if (rawField.defaultValue !== undefined) {
      if (
        typeof rawField.defaultValue === "string" ||
        typeof rawField.defaultValue === "number" ||
        typeof rawField.defaultValue === "boolean"
      ) {
        entries.push([col, rawField.defaultValue]);
      } else {
        hasUnsatisfiedRequired = true;
      }
    } else if (rawField.required === true) {
      hasUnsatisfiedRequired = true;
    }
  }
  return { entries, hasUnsatisfiedRequired };
}

function adminDefaults(
  profile: Profile,
): { roleColumn: string; role: string; bannedColumn: string } | null {
  const admin = (profile as Record<string, unknown>).admin;
  if (!isRecord(admin)) return null;
  const schema = isRecord(admin.schema) ? admin.schema : {};
  const userSchema = isRecord(schema.user) ? schema.user : {};
  const fields = isRecord(userSchema.fields) ? userSchema.fields : {};
  const roleColumn =
    typeof fields.role === "string" && fields.role.length > 0
      ? fields.role
      : "role";
  const bannedColumn =
    typeof fields.banned === "string" && fields.banned.length > 0
      ? fields.banned
      : "banned";
  const role =
    typeof admin.defaultRole === "string" && admin.defaultRole.length > 0
      ? admin.defaultRole
      : "user";
  return { roleColumn, role, bannedColumn };
}

function twoFactorEnabledColumn(profile: Profile): string | null {
  const tf = (profile as Record<string, unknown>).twoFactor;
  if (!isRecord(tf)) return null;
  const schema = isRecord(tf.schema) ? tf.schema : {};
  const userSchema = isRecord(schema.user) ? schema.user : {};
  const fields = isRecord(userSchema.fields) ? userSchema.fields : {};
  return typeof fields.twoFactorEnabled === "string" &&
    fields.twoFactorEnabled.length > 0
    ? fields.twoFactorEnabled
    : "twoFactorEnabled";
}

export function canFastSeedProfile(profile: Profile): boolean {
  if (idStrategyOf(profile) === "custom") return false;
  const options = isRecord(profile.options) ? profile.options : {};
  const userCfg = isRecord(options.user) ? options.user : {};
  if (userCfg.validateUserInfo !== undefined) return false;
  const effects = (profile as Record<string, unknown>).effects;
  if (isRecord(effects) && Array.isArray(effects.hooks)) {
    for (const hook of effects.hooks) {
      if (isRecord(hook) && hook.hook === "user.create.after") return false;
    }
  }
  const stripe = (profile as Record<string, unknown>).stripe;
  if (isRecord(stripe) && stripe.createCustomerOnSignUp === true) return false;
  for (const model of ["user", "account", "session"] as const) {
    if (collectAdditionalFieldDefaults(profile, model).hasUnsatisfiedRequired) {
      return false;
    }
  }
  return true;
}

export type SeedUserOptions = {
  email?: string | undefined;
  label?: string | undefined;
  name?: string | undefined;
  password?: string | undefined;
  emailVerified?: boolean | undefined;
  role?: string | undefined;
  schema?: string | undefined;
  userTable?: string | undefined;
  emailColumn?: string | undefined;
  verifiedColumn?: string | undefined;
  roleColumn?: string | undefined;
  createSession?: boolean | undefined;
  createAccount?: boolean | undefined;
  sessionTtlSeconds?: number | undefined;
  userExtraFields?: Record<string, unknown> | undefined;
  populateJar?: SideClient | undefined;
};

export type SeededUser = {
  id: string;
  userId: string;
  email: string;
  password: string;
  name: string;
  token: string;
  sessionId: string;
  cookie: string;
  setCookieHeader: string;
};

// Seeds a user, credential account (with a precomputed real RFC 7914 scrypt
// hash), and signed session directly into the pairing's isolated PostgreSQL
// database in ~1.5ms. Works identically across all 7 pairings (upstream,
// embedded Blood, standalone Blood) with zero changes to production code.
export async function seedAuthenticatedUser(
  s: Pair,
  options: SeedUserOptions = {},
): Promise<SeededUser> {
  const profile = s.profile;
  const label = options.label ?? "seeded";
  const email = (
    options.email ?? `${label}-${randomBytes(6).toString("hex")}@example.test`
  ).toLowerCase();
  const password = options.password ?? FAST_TEST_PASSWORD;
  const name = options.name ?? `${label} User`;
  const emailVerified = options.emailVerified ?? false;
  const schema = options.schema ?? profile.schema ?? "public";
  const strategy = idStrategyOf(profile);

  const userTable = options.userTable ?? modelTableName(profile, "user");
  const accountTable = modelTableName(profile, "account");
  const sessionTable = modelTableName(profile, "session");

  const uIdCol = modelFieldName(profile, "user", "id");
  const uNameCol = modelFieldName(profile, "user", "name");
  const uEmailCol =
    options.emailColumn ?? modelFieldName(profile, "user", "email");
  const uVerifiedCol =
    options.verifiedColumn ?? modelFieldName(profile, "user", "emailVerified");
  const uCreatedCol = modelFieldName(profile, "user", "createdAt");
  const uUpdatedCol = modelFieldName(profile, "user", "updatedAt");

  const aIdCol = modelFieldName(profile, "account", "id");
  const aAccountIdCol = modelFieldName(profile, "account", "accountId");
  const aProviderIdCol = modelFieldName(profile, "account", "providerId");
  const aUserIdCol = modelFieldName(profile, "account", "userId");
  const aPasswordCol = modelFieldName(profile, "account", "password");
  const aCreatedCol = modelFieldName(profile, "account", "createdAt");
  const aUpdatedCol = modelFieldName(profile, "account", "updatedAt");

  const sIdCol = modelFieldName(profile, "session", "id");
  const sExpiresCol = modelFieldName(profile, "session", "expiresAt");
  const sTokenCol = modelFieldName(profile, "session", "token");
  const sCreatedCol = modelFieldName(profile, "session", "createdAt");
  const sUpdatedCol = modelFieldName(profile, "session", "updatedAt");
  const sUserIdCol = modelFieldName(profile, "session", "userId");

  const profileOpts = isRecord(profile.options) ? profile.options : {};
  const sessionOpts = isRecord(profileOpts.session) ? profileOpts.session : {};
  const defaultTtlSeconds =
    typeof sessionOpts.expiresIn === "number" && sessionOpts.expiresIn > 0
      ? sessionOpts.expiresIn
      : 60 * 60 * 24 * 7;

  const now = new Date();
  const expiresAt = new Date(
    now.getTime() + (options.sessionTtlSeconds ?? defaultTtlSeconds) * 1000,
  );
  const passwordHash =
    options.createAccount === false ? "" : precomputedScryptHash(password);
  const userIdVal = generateSyntheticId(strategy);
  const accountIdVal = generateSyntheticId(strategy);
  const sessionIdVal = generateSyntheticId(strategy);
  const sessionToken = randomBytes(24).toString("base64url");

  const userColMap = new Map<string, unknown>();
  if (userIdVal !== null) userColMap.set(uIdCol, userIdVal);
  userColMap.set(uNameCol, name);
  userColMap.set(uEmailCol, email);
  userColMap.set(uVerifiedCol, emailVerified);
  userColMap.set(uCreatedCol, now);
  userColMap.set(uUpdatedCol, now);

  const adminCfg = adminDefaults(profile);
  if (options.role !== undefined) {
    userColMap.set(options.roleColumn ?? adminCfg?.roleColumn ?? "role", options.role);
  } else if (adminCfg !== null) {
    userColMap.set(options.roleColumn ?? adminCfg.roleColumn, adminCfg.role);
  }
  if (adminCfg !== null && !userColMap.has(adminCfg.bannedColumn)) {
    userColMap.set(adminCfg.bannedColumn, false);
  }
  const tfCol = twoFactorEnabledColumn(profile);
  if (tfCol !== null && !userColMap.has(tfCol)) {
    userColMap.set(tfCol, false);
  }
  for (const [col, val] of collectAdditionalFieldDefaults(profile, "user").entries) {
    if (!userColMap.has(col)) userColMap.set(col, val);
  }
  if (options.userExtraFields) {
    for (const [col, val] of Object.entries(options.userExtraFields)) {
      userColMap.set(col, val);
    }
  }
  const userCols = [...userColMap.keys()];
  const userVals = [...userColMap.values()];
  const userPlaceholders = userVals.map((_, idx) => `$${idx + 1}`).join(", ");

  const client = await s.db.connect();
  try {
    await client.query("BEGIN");
    const uRes = await client.query<{ id: unknown }>(
      `INSERT INTO ${quoteIdent(schema)}.${quoteIdent(userTable)} (${userCols.map(quoteIdent).join(", ")}) VALUES (${userPlaceholders}) RETURNING ${quoteIdent(uIdCol)} AS id`,
      userVals,
    );
    const rawUserId = uRes.rows[0]?.id;
    if (rawUserId === undefined || rawUserId === null) {
      throw new Error("seedAuthenticatedUser failed to insert user row");
    }
    const persistedUserId = String(rawUserId);

    if (options.createAccount !== false) {
      const accColMap = new Map<string, unknown>();
      if (accountIdVal !== null) accColMap.set(aIdCol, accountIdVal);
      accColMap.set(aAccountIdCol, persistedUserId);
      accColMap.set(aProviderIdCol, "credential");
      accColMap.set(aUserIdCol, rawUserId);
      accColMap.set(aPasswordCol, passwordHash);
      accColMap.set(aCreatedCol, now);
      accColMap.set(aUpdatedCol, now);
      for (const [col, val] of collectAdditionalFieldDefaults(profile, "account").entries) {
        if (!accColMap.has(col)) accColMap.set(col, val);
      }
      const accCols = [...accColMap.keys()];
      const accVals = [...accColMap.values()];
      const accPlaceholders = accVals.map((_, idx) => `$${idx + 1}`).join(", ");
      await client.query(
        `INSERT INTO ${quoteIdent(schema)}.${quoteIdent(accountTable)} (${accCols.map(quoteIdent).join(", ")}) VALUES (${accPlaceholders})`,
        accVals,
      );
    }

    let persistedSessionId = "";
    let cookie = "";
    let setCookieHeader = "";
    if (options.createSession !== false) {
      const sesColMap = new Map<string, unknown>();
      if (sessionIdVal !== null) sesColMap.set(sIdCol, sessionIdVal);
      sesColMap.set(sExpiresCol, expiresAt);
      sesColMap.set(sTokenCol, sessionToken);
      sesColMap.set(sCreatedCol, now);
      sesColMap.set(sUpdatedCol, now);
      sesColMap.set(sUserIdCol, rawUserId);
      for (const [col, val] of collectAdditionalFieldDefaults(profile, "session").entries) {
        if (!sesColMap.has(col)) sesColMap.set(col, val);
      }
      const sesCols = [...sesColMap.keys()];
      const sesVals = [...sesColMap.values()];
      const sesPlaceholders = sesVals.map((_, idx) => `$${idx + 1}`).join(", ");
      const sRes = await client.query<{ id: unknown }>(
        `INSERT INTO ${quoteIdent(schema)}.${quoteIdent(sessionTable)} (${sesCols.map(quoteIdent).join(", ")}) VALUES (${sesPlaceholders}) RETURNING ${quoteIdent(sIdCol)} AS id`,
        sesVals,
      );
      persistedSessionId = String(sRes.rows[0]?.id ?? "");
      cookie = signSessionCookie(profile, sessionToken);
      const ttl = options.sessionTtlSeconds ?? defaultTtlSeconds;
      setCookieHeader = `${cookie}; Max-Age=${ttl}; Path=/; HttpOnly; SameSite=Lax`;
    }

    await client.query("COMMIT");
    if (setCookieHeader && options.populateJar) {
      options.populateJar.setCookie(setCookieHeader);
    }
    return {
      id: persistedUserId,
      userId: persistedUserId,
      email,
      password,
      name,
      token: sessionToken,
      sessionId: persistedSessionId,
      cookie,
      setCookieHeader,
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

export async function seedAuthenticatedUserForSide(
  side: Side,
  options: SeedUserOptions = {},
): Promise<SeededUser | null> {
  const pair = pairForSide(side);
  if (!pair || !canFastSeedProfile(pair.profile)) return null;
  return await seedAuthenticatedUser(pair, options);
}

export async function seedSessionForEmail(
  side: Side,
  email: string,
  options: {
    schema?: string | undefined;
    userTable?: string | undefined;
    emailColumn?: string | undefined;
    sessionTtlSeconds?: number | undefined;
    populateJar?: SideClient | undefined;
  } = {},
): Promise<{
  userId: string;
  sessionId: string;
  token: string;
  cookie: string;
  setCookieHeader: string;
} | null> {
  const pair = pairForSide(side);
  if (!pair || !canFastSeedProfile(pair.profile)) return null;
  const profile = pair.profile;
  const schema = options.schema ?? profile.schema ?? "public";
  const strategy = idStrategyOf(profile);
  const userTable = options.userTable ?? modelTableName(profile, "user");
  const sessionTable = modelTableName(profile, "session");
  const uIdCol = modelFieldName(profile, "user", "id");
  const uEmailCol =
    options.emailColumn ?? modelFieldName(profile, "user", "email");
  const sIdCol = modelFieldName(profile, "session", "id");
  const sExpiresCol = modelFieldName(profile, "session", "expiresAt");
  const sTokenCol = modelFieldName(profile, "session", "token");
  const sCreatedCol = modelFieldName(profile, "session", "createdAt");
  const sUpdatedCol = modelFieldName(profile, "session", "updatedAt");
  const sUserIdCol = modelFieldName(profile, "session", "userId");

  const profileOpts = isRecord(profile.options) ? profile.options : {};
  const sessionOpts = isRecord(profileOpts.session) ? profileOpts.session : {};
  const defaultTtlSeconds =
    typeof sessionOpts.expiresIn === "number" && sessionOpts.expiresIn > 0
      ? sessionOpts.expiresIn
      : 60 * 60 * 24 * 7;
  const ttl = options.sessionTtlSeconds ?? defaultTtlSeconds;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttl * 1000);
  const sessionIdVal = generateSyntheticId(strategy);
  const sessionToken = randomBytes(24).toString("base64url");

  const client = await pair.db.connect();
  try {
    await client.query("BEGIN");
    const uRes = await client.query<{ id: unknown }>(
      `SELECT ${quoteIdent(uIdCol)} AS id FROM ${quoteIdent(schema)}.${quoteIdent(userTable)} WHERE ${quoteIdent(uEmailCol)} = $1`,
      [email.toLowerCase()],
    );
    const rawUserId = uRes.rows[0]?.id;
    if (rawUserId === undefined || rawUserId === null) {
      await client.query("ROLLBACK");
      return null;
    }
    const sesColMap = new Map<string, unknown>();
    if (sessionIdVal !== null) sesColMap.set(sIdCol, sessionIdVal);
    sesColMap.set(sExpiresCol, expiresAt);
    sesColMap.set(sTokenCol, sessionToken);
    sesColMap.set(sCreatedCol, now);
    sesColMap.set(sUpdatedCol, now);
    sesColMap.set(sUserIdCol, rawUserId);
    for (const [col, val] of collectAdditionalFieldDefaults(profile, "session")
      .entries) {
      if (!sesColMap.has(col)) sesColMap.set(col, val);
    }
    const sesCols = [...sesColMap.keys()];
    const sesVals = [...sesColMap.values()];
    const sesPlaceholders = sesVals.map((_, idx) => `$${idx + 1}`).join(", ");
    const sRes = await client.query<{ id: unknown }>(
      `INSERT INTO ${quoteIdent(schema)}.${quoteIdent(sessionTable)} (${sesCols.map(quoteIdent).join(", ")}) VALUES (${sesPlaceholders}) RETURNING ${quoteIdent(sIdCol)} AS id`,
      sesVals,
    );
    await client.query("COMMIT");
    const cookie = signSessionCookie(profile, sessionToken);
    const setCookieHeader = `${cookie}; Max-Age=${ttl}; Path=/; HttpOnly; SameSite=Lax`;
    if (options.populateJar) {
      options.populateJar.setCookie(setCookieHeader);
    }
    return {
      userId: String(rawUserId),
      sessionId: String(sRes.rows[0]?.id ?? ""),
      token: sessionToken,
      cookie,
      setCookieHeader,
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}
