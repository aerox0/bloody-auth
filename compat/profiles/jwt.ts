import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileJwtConfig,
  ProfileOptions,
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

function jwtProfileFor(input: {
  id: string;
  jwt?: ProfileJwtConfig;
  base?: Profile;
  options?: Record<string, unknown>;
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
    ...(input.jwt !== undefined ? { jwt: input.jwt } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `JWT User ${suffix}`,
          email: `jwt-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

const cookieCacheSessionOptions = {
  session: {
    cookieCache: {
      enabled: true,
      strategy: "jwt",
      maxAge: 300,
      version: "1",
      refreshCache: false,
    },
  },
};

export const jwtProfile: Profile = jwtProfileFor({
  id: "jwt",
  jwt: { sessionCookieCache: true, jwks: {}, jwt: {} },
  options: cookieCacheSessionOptions,
});

export const jwtChunkedProfile: Profile = jwtProfileFor({
  id: "jwt-chunked",
  jwt: { sessionCookieCache: true, jwks: {}, jwt: {} },
  options: {
    ...cookieCacheSessionOptions,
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
  },
});

export const jwtDisabledProfile: Profile = jwtProfileFor({
  id: "jwt-disabled",
});

export const jwtDefaultProfile: Profile = jwtProfileFor({
  id: "jwt-default",
  jwt: { jwks: {}, jwt: {} },
});

export const jwtEs256Profile: Profile = jwtProfileFor({
  id: "jwt-es256",
  jwt: { jwks: { keyPairConfig: { alg: "ES256" } } },
});

export const jwtEs512Profile: Profile = jwtProfileFor({
  id: "jwt-es512",
  jwt: { jwks: { keyPairConfig: { alg: "ES512" } } },
});

export const jwtPs256Profile: Profile = jwtProfileFor({
  id: "jwt-ps256",
  jwt: {
    jwks: { keyPairConfig: { alg: "PS256", modulusLength: 2048 } },
  },
});

export const jwtRs256Profile: Profile = jwtProfileFor({
  id: "jwt-rs256",
  jwt: {
    jwks: { keyPairConfig: { alg: "RS256", modulusLength: 2048 } },
  },
});

export const jwtPlaintextKeyProfile: Profile = jwtProfileFor({
  id: "jwt-plaintext-key",
  jwt: {
    jwks: {
      keyPairConfig: { alg: "EdDSA", crv: "Ed25519" },
      disablePrivateKeyEncryption: true,
    },
  },
});

export const jwtRotationProfile: Profile = jwtProfileFor({
  id: "jwt-rotation",
  jwt: {
    jwks: { rotationInterval: 1, gracePeriod: 2 },
  },
});

export const jwtCustomPathProfile: Profile = jwtProfileFor({
  id: "jwt-custom-path",
  jwt: {
    jwks: { jwksPath: "/.well-known/jwks.json" },
  },
});

export const jwtRemoteUrlProfile: Profile = jwtProfileFor({
  id: "jwt-remote-url",
  jwt: {
    jwks: {
      remoteUrl: "https://example.test/.well-known/jwks.json",
      keyPairConfig: { alg: "ES256" },
    },
  },
});

export const jwtDisableHeaderProfile: Profile = jwtProfileFor({
  id: "jwt-disable-header",
  jwt: {
    disableSettingJwtHeader: true,
    sessionCookieCache: true,
    jwks: {},
    jwt: {},
  },
  options: cookieCacheSessionOptions,
});

export const jwtOverridesProfile: Profile = jwtProfileFor({
  id: "jwt-overrides",
  jwt: {
    jwt: {
      issuer: "https://issuer.example.test",
      audience: ["aud-one", "aud-two"],
      expirationTime: "5m",
      definePayload: { role: "admin", customClaim: 42 },
      subject: "user.email",
    },
  },
});

export const jwtExpirationNumberProfile: Profile = jwtProfileFor({
  id: "jwt-expiration-number",
  jwt: {
    jwt: {
      issuer: "https://issuer.example.test",
      audience: "aud-number",
      expirationTime: 4102444800,
    },
  },
});

export const jwtKeyPairConfigsProfile: Profile = jwtProfileFor({
  id: "jwt-key-pair-configs",
  jwt: {
    jwks: {
      keyPairConfig: { alg: "EdDSA", crv: "Ed25519" },
      keyPairConfigs: [{ alg: "ES256" }, { alg: "RS256", modulusLength: 2048 }],
    },
  },
});

export const jwtMappedProfile: Profile = jwtProfileFor({
  id: "jwt-mapped",
  base: mappingProfile("uuid", "renamed"),
  jwt: {
    jwks: {},
    schema: {
      jwks: {
        modelName: "app_jwk",
        fields: {
          publicKey: "public_key",
          privateKey: "private_key",
          createdAt: "created_at",
          expiresAt: "expires_at",
          alg: "alg",
          crv: "crv",
        },
      },
    },
  },
});

export const jwtSerialProfile: Profile = jwtProfileFor({
  id: "jwt-serial",
  base: mappingProfile("serial", "default"),
  jwt: { jwks: {} },
});

export const jwtConfiguredProfile: Profile = jwtProfileFor({
  id: "jwt-configured",
  base: mappingProfile("configured", "default"),
  jwt: { jwks: {} },
});

export default jwtProfile;
