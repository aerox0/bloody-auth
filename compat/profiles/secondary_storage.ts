import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export function redisSessionsOnlyProfile(
  redisUrl: string,
  keyPrefix: string,
): Profile {
  return {
    ...defaultProfile,
    id: "secondary-redis-only",
    schema: "public",
    secondaryStorage: {
      kind: "redis",
      url: redisUrl,
      keyPrefix,
    },
    options: {
      ...defaultProfile.options,
      session: {
        storeSessionInDatabase: false,
        preserveSessionInDatabase: false,
      },
    },
  };
}

export function redisDualStoreProfile(
  redisUrl: string,
  keyPrefix: string,
): Profile {
  return {
    ...defaultProfile,
    id: "secondary-redis-dual-store",
    schema: "public",
    secondaryStorage: {
      kind: "redis",
      url: redisUrl,
      keyPrefix,
    },
    options: {
      ...defaultProfile.options,
      session: {
        storeSessionInDatabase: true,
        preserveSessionInDatabase: false,
      },
    },
  };
}

export function redisPreserveInDbProfile(
  redisUrl: string,
  keyPrefix: string,
): Profile {
  return {
    ...defaultProfile,
    id: "secondary-redis-preserve-db",
    schema: "public",
    secondaryStorage: {
      kind: "redis",
      url: redisUrl,
      keyPrefix,
    },
    options: {
      ...defaultProfile.options,
      session: {
        storeSessionInDatabase: true,
        preserveSessionInDatabase: true,
      },
    },
  };
}

export function redisRateLimitProfile(
  redisUrl: string,
  keyPrefix: string,
): Profile {
  return {
    ...defaultProfile,
    id: "secondary-redis-rate-limit",
    schema: "public",
    secondaryStorage: {
      kind: "redis",
      url: redisUrl,
      keyPrefix,
    },
    options: {
      ...defaultProfile.options,
      rateLimit: {
        enabled: true,
        storage: "secondary-storage",
        window: 60,
        max: 3,
        customRules: {
          "/ok": { window: 60, max: 3 },
        },
      },
    },
  };
}

export function redisVerificationOnlyProfile(
  redisUrl: string,
  keyPrefix: string,
): Profile {
  return {
    ...defaultProfile,
    id: "secondary-redis-verification",
    schema: "public",
    secondaryStorage: {
      kind: "redis",
      url: redisUrl,
      keyPrefix,
    },
    options: {
      ...defaultProfile.options,
      verification: {
        storeInDatabase: false,
      },
    },
  };
}
