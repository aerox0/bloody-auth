import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileOptions,
  ProfilePasskeyConfig,
} from "../harness/profile.js";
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

function passkeyProfileFor(input: {
  id: string;
  passkey?: ProfilePasskeyConfig;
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
    proxyHost: "localhost",
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.passkey !== undefined ? { passkey: input.passkey } : {}),
    ...(input.effects !== undefined ? { effects: input.effects } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Passkey User ${suffix}`,
          email: `passkey-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const passkeyProfile: Profile = passkeyProfileFor({
  id: "passkey",
  passkey: {},
});

export const passkeyDisabledProfile: Profile = passkeyProfileFor({
  id: "passkey-disabled",
});

export const passkeyRequiredUvProfile: Profile = passkeyProfileFor({
  id: "passkey-required-uv",
  passkey: {
    authenticatorSelection: { userVerification: "required" },
  },
});

export const passkeyAlgorithmsProfile: Profile = passkeyProfileFor({
  id: "passkey-algorithms",
  passkey: {
    registration: { supportedAlgorithmIDs: [-257, -36, -35] },
  },
});

export const passkeyOptionsProfile: Profile = passkeyProfileFor({
  id: "passkey-options",
  passkey: {
    rpID: "example.test",
    rpName: "Example RP",
    origin: ["https://app.example.test", "https://admin.example.test"],
    authenticatorSelection: {
      authenticatorAttachment: "platform",
      residentKey: "required",
      requireResidentKey: true,
      userVerification: "required",
    },
    advanced: { webAuthnChallengeCookie: "custom-passkey" },
    registration: { extensions: { uvm: true, credProps: false } },
    authentication: { extensions: { prf: { eval: { first: "c3ludGhldGlj" } } } },
  },
});

export const passkeyResolveEmailProfile: Profile = passkeyProfileFor({
  id: "passkey-resolve-email",
  passkey: {
    registration: {
      requireSession: false,
      resolveUser: {
        kind: "existing_email",
        email: "passkey-resolve@example.test",
      },
    },
  },
});

export const passkeyResolveIdProfile: Profile = passkeyProfileFor({
  id: "passkey-resolve-id",
  passkey: {
    registration: {
      requireSession: false,
      resolveUser: {
        kind: "existing_id",
        id: "passkey-resolve-id-user",
      },
    },
  },
});

export const passkeyResolveNoneProfile: Profile = passkeyProfileFor({
  id: "passkey-resolve-none",
  passkey: {
    registration: { requireSession: false },
  },
});

export const passkeyAuthAfterFailProfile: Profile = passkeyProfileFor({
  id: "passkey-auth-after-fail",
  passkey: {
    authentication: { afterVerification: { fail: true } },
  },
});

export const passkeyAfterNameProfile: Profile = passkeyProfileFor({
  id: "passkey-after-name",
  passkey: {
    registration: {
      afterVerification: { name: "Fallback Passkey Name" },
    },
  },
});

export const passkeyAfterMismatchProfile: Profile = passkeyProfileFor({
  id: "passkey-after-mismatch",
  passkey: {
    registration: {
      afterVerification: { userId: "different-user-id" },
    },
  },
});

export const passkeyAfterFailProfile: Profile = passkeyProfileFor({
  id: "passkey-after-fail",
  passkey: {
    registration: {
      requireSession: false,
      resolveUser: {
        kind: "existing_email",
        email: "passkey-resolve@example.test",
      },
      afterVerification: { fail: true },
    },
  },
});

export const passkeyPreAuthCreateProfile: Profile = passkeyProfileFor({
  id: "passkey-pre-auth-create",
  passkey: {
    registration: {
      requireSession: false,
      resolveUser: {
        kind: "fixed",
        id: "pending-passkey-user",
        name: "pending@example.test",
        displayName: "Pending User",
      },
      afterVerification: {
        createUser: {
          name: "Passkey First",
          email: "passkey-first@example.test",
        },
      },
    },
  },
});

export const passkeyVetoProfile: Profile = passkeyProfileFor({
  id: "passkey-veto",
  passkey: {},
  effects: {
    hooks: [
      {
        hook: "verification.create.before",
        name: "verification.create.before",
      },
    ],
  },
});

export const passkeyMappedProfile: Profile = passkeyProfileFor({
  id: "passkey-mapped",
  base: mappingProfile("uuid", "renamed"),
  passkey: {
    schema: {
      passkey: {
        modelName: "app_passkey",
        fields: {
          name: "label",
          publicKey: "public_key",
          userId: "user_id",
          credentialID: "credential_id",
          counter: "sign_count",
          deviceType: "device_type",
          backedUp: "backed_up",
          transports: "transports",
          createdAt: "created_at",
          aaguid: "aaguid",
        },
      },
    },
  },
});

export const passkeySerialProfile: Profile = passkeyProfileFor({
  id: "passkey-serial",
  base: mappingProfile("serial", "default"),
  passkey: {},
});

export const passkeyConfiguredProfile: Profile = passkeyProfileFor({
  id: "passkey-configured",
  base: mappingProfile("configured", "default"),
  passkey: {},
});

export default passkeyProfile;
