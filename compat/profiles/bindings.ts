import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOptions,
  ProfileOrganizationConfig,
  ProfileTwoFactorConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";

function bindingsOrganization(): ProfileOrganizationConfig {
  return {
    allowUserToCreateOrganization: true,
    creatorRole: "owner",
    membershipLimit: 100,
    invitationLimit: 100,
    invitationExpiresIn: 172_800,
    cancelPendingInvitationsOnReInvite: false,
    requireEmailVerificationOnInvitation: false,
    disableOrganizationDeletion: false,
    teams: { enabled: false },
    dynamicAccessControl: { enabled: false },
  };
}

function bindingsTwoFactor(): ProfileTwoFactorConfig {
  return {
    issuer: "Bloody Bindings Test",
    totp: { digits: 6, period: 30 },
    backupCodes: {
      storeBackupCodes: "encrypted",
      amount: 10,
      length: 10,
    },
    accountLockout: {
      enabled: true,
      maxFailedAttempts: 10,
      durationSeconds: 900,
    },
    twoFactorCookieMaxAge: 600,
    trustDeviceMaxAge: 2592000,
  };
}

function bindingsOptions(): ProfileOptions {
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
      autoSignIn: true,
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
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  } as ProfileOptions;
}

export const bindingsProfile: Profile = {
  ...defaultProfile,
  id: "bindings",
  keys: { secret: randomBytes(32).toString("base64url") },
  options: bindingsOptions(),
  organization: bindingsOrganization(),
  twoFactor: bindingsTwoFactor(),
  fixture: () => {
    const suffix = randomBytes(8).toString("hex");
    return {
      user: {
        name: `Bindings User ${suffix}`,
        email: `bindings-${suffix}@example.test`,
        password: `BindingsPass-${randomBytes(12).toString("hex")}`,
      },
    };
  },
};
