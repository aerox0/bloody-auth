import { randomBytes } from "node:crypto";
import type { Profile, ProfileAdminConfig, ProfileOptions } from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

function baseOptions(): Record<string, unknown> {
  const base = defaultProfile.options as Record<string, unknown>;
  return {
    ...base,
    trustedOrigins: ["https://trusted.example.test"],
    rateLimit: {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    },
    emailAndPassword: {
      enabled: true,
      autoSignIn: false,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    session: {
      expiresIn: 3600,
      updateAge: 300,
      freshAge: 60,
      cookieCache: {
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
  };
}

type AdminProfileInput = {
  id: string;
  admin?: ProfileAdminConfig;
  base?: Profile;
  options?: Record<string, unknown>;
};

function adminProfileFor(input: AdminProfileInput): Profile {
  const base = input.base ?? defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
      : {};
  const defaults = baseOptions();
  const baseSession =
    typeof baseRecord.session === "object" && baseRecord.session !== null
      ? (baseRecord.session as Record<string, unknown>)
      : {};
  const defaultSession = defaults.session as Record<string, unknown>;
  const baseEmail =
    typeof baseRecord.emailAndPassword === "object" &&
    baseRecord.emailAndPassword !== null
      ? (baseRecord.emailAndPassword as Record<string, unknown>)
      : {};
  const defaultEmail = defaults.emailAndPassword as Record<string, unknown>;
  const options = {
    ...defaults,
    ...baseRecord,
    ...(input.options ?? {}),
    emailAndPassword: {
      ...baseEmail,
      ...defaultEmail,
    },
    session: {
      ...baseSession,
      ...defaultSession,
    },
    rateLimit: defaults.rateLimit,
    trustedOrigins: defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      ...(defaults.advanced as Record<string, unknown>),
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.admin !== undefined ? { admin: input.admin } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Admin User ${suffix}`,
          email: `admin-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const adminProfile: Profile = adminProfileFor({
  id: "admin",
  admin: {
    defaultRole: "user",
  },
});

export const adminDisabledProfile: Profile = adminProfileFor({
  id: "admin-disabled",
});

const FULL_USER_ACTIONS = [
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
];

export const adminCustomProfile: Profile = adminProfileFor({
  id: "admin-custom",
  admin: {
    defaultRole: "user",
    adminRoles: ["super-admin"],
    roles: {
      "super-admin": {
        user: FULL_USER_ACTIONS,
        session: ["list", "revoke", "delete"],
      },
      admin: {
        user: FULL_USER_ACTIONS.filter((action) => action !== "impersonate-admins"),
        session: ["list", "revoke", "delete"],
      },
      support: {
        user: ["update"],
        session: [],
      },
      creator: {
        user: ["create"],
        session: [],
      },
      user: {
        user: [],
        session: [],
      },
    },
  },
});

export const adminOptionsProfile: Profile = adminProfileFor({
  id: "admin-options",
  base: mappingProfile("configured", "default"),
  admin: {
    defaultRole: "member",
    adminUserIds: ["cfg_user-1"],
    defaultBanReason: "Spam",
    defaultBanExpiresIn: 3600,
    impersonationSessionDuration: 120,
    bannedUserMessage: "Custom banned user message",
    allowImpersonatingAdmins: true,
  },
});

export const adminMappedProfile: Profile = adminProfileFor({
  id: "admin-mapped",
  base: mappingProfile("uuid", "renamed"),
  admin: {
    defaultRole: "user",
    schema: {
      user: {
        fields: {
          role: "user_role",
          banned: "is_banned",
          banReason: "ban_reason",
          banExpires: "ban_expires",
        },
      },
      session: {
        fields: {
          impersonatedBy: "impersonated_by",
        },
      },
    },
  },
});

export const adminSerialProfile: Profile = adminProfileFor({
  id: "admin-serial",
  base: mappingProfile("serial", "default"),
  admin: {
    defaultRole: "user",
  },
});

export const adminValidationProfile: Profile = adminProfileFor({
  id: "admin-validate-user-info",
  admin: {
    defaultRole: "user",
  },
  options: {
    user: {
      validateUserInfo: {
        action: "create-user",
        providerId: "",
        errorCode: "admin_create_blocked",
        errorDescription: "This email domain is not allowed",
      },
    },
  },
});

export const adminEdgeProfile: Profile = adminProfileFor({
  id: "admin-edge",
  admin: {
    defaultRole: "user,admin",
    adminRoles: [],
    defaultBanExpiresIn: 0,
    impersonationSessionDuration: 0,
  },
});

export default adminProfile;
