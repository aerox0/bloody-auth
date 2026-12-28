import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOptions,
  ProfileSiweConfig,
} from "../harness/profile.js";
import { siweAddressFromPrivateKey } from "../harness/siwe-wallet.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const SIWE_ENS_WALLET_PRIVATE_KEY =
  "0x0000000000000000000000000000000000000000000000000000000000000002";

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
      autoSignIn: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    session: {
      cookieCache: { enabled: false },
    },
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function siweProfileFor(input: {
  id: string;
  siwe?: ProfileSiweConfig;
  base?: Profile;
  options?: Record<string, unknown>;
  effects?: Profile["effects"];
}): Profile {
  const base = input.base ?? defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
      : {};
  const baseEmail =
    typeof baseRecord.emailAndPassword === "object" &&
    baseRecord.emailAndPassword !== null
      ? (baseRecord.emailAndPassword as Record<string, unknown>)
      : {};
  const baseSession =
    typeof baseRecord.session === "object" && baseRecord.session !== null
      ? (baseRecord.session as Record<string, unknown>)
      : {};
  const defaults = baseOptions();
  const inputOptions = input.options ?? {};
  const inputAdvanced =
    typeof inputOptions.advanced === "object" && inputOptions.advanced !== null
      ? (inputOptions.advanced as Record<string, unknown>)
      : {};
  const options = {
    ...defaults,
    ...baseRecord,
    ...inputOptions,
    emailAndPassword: {
      ...baseEmail,
      ...(defaults.emailAndPassword as Record<string, unknown>),
      ...((inputOptions.emailAndPassword as Record<string, unknown>) ?? {}),
    },
    session: {
      ...baseSession,
      ...(defaults.session as Record<string, unknown>),
      ...((inputOptions.session as Record<string, unknown>) ?? {}),
    },
    rateLimit:
      inputOptions.rateLimit ?? baseRecord.rateLimit ?? defaults.rateLimit,
    trustedOrigins:
      inputOptions.trustedOrigins ??
      baseRecord.trustedOrigins ??
      defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      ...(defaults.advanced as Record<string, unknown>),
      ...inputAdvanced,
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.siwe !== undefined ? { siwe: input.siwe } : {}),
    ...(input.effects !== undefined ? { effects: input.effects } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `SIWE User ${suffix}`,
          email: `siwe-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const siweProfile: Profile = siweProfileFor({
  id: "siwe",
  siwe: { domain: "example.com" },
});

export const siweDisabledProfile: Profile = siweProfileFor({
  id: "siwe-disabled",
});

export const siweEmailDomainProfile: Profile = siweProfileFor({
  id: "siwe-email-domain",
  siwe: {
    domain: "example.com",
    emailDomainName: "siwe.example.test",
  },
});

export const siweAnonymousFalseProfile: Profile = siweProfileFor({
  id: "siwe-anonymous-false",
  siwe: {
    domain: "example.com",
    anonymous: false,
  },
});

export const siweEnsProfile: Profile = siweProfileFor({
  id: "siwe-ens",
  siwe: {
    domain: "example.com",
    ensLookup: [
      {
        walletAddress: siweAddressFromPrivateKey(SIWE_ENS_WALLET_PRIVATE_KEY),
        name: "alice.eth",
        avatar: "https://avatars.example.test/alice.png",
      },
    ],
  },
});

export const siweInvalidNonceProfile: Profile = siweProfileFor({
  id: "siwe-invalid-nonce",
  siwe: {
    domain: "example.com",
    nonce: { kind: "fixed", value: "your-secure-random-nonce" },
  },
});

export const siweFixedNonceProfile: Profile = siweProfileFor({
  id: "siwe-fixed-nonce",
  siwe: {
    domain: "example.com",
    nonce: { kind: "fixed", value: "A1b2C3d4E5f6G7h8J" },
  },
});

export const siweVetoProfile: Profile = siweProfileFor({
  id: "siwe-veto",
  siwe: { domain: "example.com" },
  effects: {
    hooks: [
      {
        hook: "verification.create.before",
        name: "verification.create.before",
      },
    ],
  },
});

export const siweBlockedProfile: Profile = siweProfileFor({
  id: "siwe-blocked",
  siwe: { domain: "example.com" },
  options: {
    user: {
      validateUserInfo: {
        action: "create-user",
        method: "siwe",
        errorCode: "siwe_blocked",
        errorDescription: "SIWE sign-up is not allowed",
      },
    },
  },
});

export const siweEffectsProfile: Profile = siweProfileFor({
  id: "siwe-effects",
  siwe: { domain: "example.com" },
  effects: {
    hooks: [
      { hook: "user.create.after", name: "siwe.user.create.after" },
      {
        hook: "verification.create.after",
        name: "siwe.verification.create.after",
      },
      {
        hook: "verification.delete.after",
        name: "siwe.verification.delete.after",
      },
    ],
  },
});

export const siweMappedProfile: Profile = siweProfileFor({
  id: "siwe-mapped",
  base: mappingProfile("uuid", "renamed"),
  siwe: {
    domain: "example.com",
    schema: {
      walletAddress: {
        modelName: "app_wallet_address",
        fields: {
          userId: "user_id",
          address: "wallet_address",
          chainId: "chain_id",
          isPrimary: "is_primary",
          createdAt: "created_at",
        },
      },
    },
  },
});

export const siweSerialProfile: Profile = siweProfileFor({
  id: "siwe-serial",
  base: mappingProfile("serial", "default"),
  siwe: { domain: "example.com" },
});

export const siweConfiguredProfile: Profile = siweProfileFor({
  id: "siwe-configured",
  base: mappingProfile("configured", "default"),
  siwe: { domain: "example.com" },
});

export default siweProfile;
