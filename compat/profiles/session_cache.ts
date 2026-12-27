import type { Profile, ProfileOptions } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const SESSION_CACHE_CURRENT_VERSION = 2;
export const SESSION_CACHE_PREVIOUS_VERSION = 1;
export const SESSION_CACHE_ROTATED_VERSION = 3;

export const SESSION_CACHE_CURRENT_SECRET =
  "synthetic-session-cache-current-secret-0123456789abcdef";
export const SESSION_CACHE_PREVIOUS_SECRET =
  "synthetic-session-cache-previous-secret-0123456789abcdef";
export const SESSION_CACHE_LEGACY_SECRET =
  "synthetic-session-cache-legacy-secret-0123456789abcdef";
export const SESSION_CACHE_ROTATED_SECRET =
  "synthetic-session-cache-rotated-secret-0123456789abcdef";

export type SessionCacheStrategy = "compact" | "jwt" | "jwe";

type SessionCacheOptions = {
  enabled?: boolean;
  strategy?: SessionCacheStrategy;
  maxAge?: number;
  version?: string;
  refreshCache?: boolean | { updateAge?: number };
};

type SessionCacheProfileInput = {
  id: string;
  cookieCache: SessionCacheOptions;
  deferSessionRefresh?: boolean;
  disableSessionRefresh?: boolean;
  keys?: Profile["keys"];
  account?: Record<string, unknown>;
  user?: Record<string, unknown>;
  sessionExtra?: Record<string, unknown>;
  advanced?: Record<string, unknown>;
};

export function sessionCacheProfileFor(
  input: SessionCacheProfileInput,
): Profile {
  const base = defaultProfile;
  const baseOptions = base.options as Record<string, unknown>;
  const options: Record<string, unknown> = {
    ...baseOptions,
    emailAndPassword: {
      enabled: true,
      autoSignIn: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    rateLimit: {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    },
    session: {
      expiresIn: 3600,
      updateAge: 300,
      freshAge: 60,
      deferSessionRefresh: input.deferSessionRefresh ?? false,
      disableSessionRefresh: input.disableSessionRefresh ?? false,
      cookieCache: {
        enabled: input.cookieCache.enabled ?? true,
        strategy: input.cookieCache.strategy ?? "compact",
        maxAge: input.cookieCache.maxAge ?? 300,
        version: input.cookieCache.version ?? "1",
        refreshCache: input.cookieCache.refreshCache ?? false,
      },
      ...(input.sessionExtra ?? {}),
    },
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      ...(input.advanced ?? {}),
    },
  };
  if (input.account !== undefined) {
    options.account = input.account;
  }
  if (input.user !== undefined) {
    options.user = input.user;
  }
  return {
    ...base,
    id: input.id,
    keys: input.keys ?? base.keys,
    options: options as ProfileOptions,
  };
}

/// Default session_cache scenario profile: compact cache enabled, deferred
/// refresh off, matched explicit origin/CSRF policy.
export const sessionCacheProfile: Profile = sessionCacheProfileFor({
  id: "session-cache",
  cookieCache: {
    enabled: true,
    strategy: "compact",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
});

export const sessionCacheOffProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-off",
  cookieCache: { enabled: false },
});

export const sessionCacheJwtProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-jwt",
  cookieCache: {
    enabled: true,
    strategy: "jwt",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
});

export const sessionCacheJweProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-jwe",
  cookieCache: {
    enabled: true,
    strategy: "jwe",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
});

export const sessionCacheDeferredProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-deferred",
  cookieCache: {
    enabled: true,
    strategy: "compact",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
  deferSessionRefresh: true,
});

export const sessionCacheChunkedProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-chunked",
  cookieCache: {
    enabled: true,
    strategy: "compact",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
  user: {
    additionalFields: {
      bio: {
        type: "string",
        required: false,
        input: true,
        returned: true,
      },
    },
  },
});

export const sessionCacheAccountProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-account",
  cookieCache: {
    enabled: true,
    strategy: "jwe",
    maxAge: 120,
    version: "1",
    refreshCache: false,
  },
  account: { storeAccountCookie: true },
});

export const sessionCacheAccountZeroMaxAgeProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-account-zero-max-age",
  cookieCache: {
    enabled: true,
    strategy: "jwe",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
  account: { storeAccountCookie: true },
  advanced: {
    cookies: {
      account_data: {
        attributes: { maxAge: 0 },
      },
    },
  },
});

export const sessionCacheRotatedProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-rotated",
  cookieCache: {
    enabled: true,
    strategy: "jwe",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
  keys: {
    secret: SESSION_CACHE_CURRENT_SECRET,
    version: SESSION_CACHE_CURRENT_VERSION,
    previous: [
      {
        version: SESSION_CACHE_PREVIOUS_VERSION,
        secret: SESSION_CACHE_PREVIOUS_SECRET,
      },
    ],
    legacySecret: SESSION_CACHE_LEGACY_SECRET,
  },
});

export const sessionCacheRetiredProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-retired",
  cookieCache: {
    enabled: true,
    strategy: "jwe",
    maxAge: 300,
    version: "1",
    refreshCache: false,
  },
  keys: {
    secret: SESSION_CACHE_CURRENT_SECRET,
    version: SESSION_CACHE_CURRENT_VERSION,
  },
});

export const sessionCacheCustomCookiesProfile: Profile = sessionCacheProfileFor({
  id: "session-cache-cookies",
  cookieCache: {
    enabled: true,
    strategy: "compact",
    maxAge: 180,
    version: "1",
    refreshCache: false,
  },
  advanced: {
    cookiePrefix: "custom-auth",
    cookies: {
      session_token: {
        attributes: { path: "/auth", sameSite: "strict" },
      },
      session_data: {
        attributes: { path: "/cache" },
      },
    },
  },
});

export default sessionCacheProfile;
