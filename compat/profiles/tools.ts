import { randomBytes } from "node:crypto";
import type { Profile, ProfileOptions } from "../harness/profile.js";
import {
  CODES_EMAIL_TEMPLATE,
  codesDeliveryConfig,
  defaultEmailOtp,
} from "./codes.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const TOOLS_ENV = {
  emailUrl: "BLOOD_TEST_TOOLS_EMAIL_URL",
  emailToken: "BLOOD_TEST_TOOLS_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_TOOLS_SMS_URL",
  smsToken: "BLOOD_TEST_TOOLS_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_TOOLS_CA_FILE",
} as const;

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
      cookieCache: { enabled: false },
    },
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
  };
}

function makeToolsProfile(input: {
  id: string;
  base?: Profile;
  organization?: boolean;
  emailOtp?: boolean;
  openApi?: boolean;
  additionalSessionField?: boolean;
  idGeneration?: "uuid" | "serial";
}): Profile {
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
  const sessionOptions: Record<string, unknown> = {
    ...baseSession,
    ...defaultSession,
    ...(input.additionalSessionField
      ? {
          additionalFields: {
            fixtureRegion: {
              type: "string",
              required: false,
              defaultValue: "us-east",
              input: true,
              returned: true,
            },
          },
        }
      : {}),
  };
  const databaseAdvanced =
    input.idGeneration === "uuid"
      ? { database: { generateId: "uuid" } }
      : input.idGeneration === "serial"
        ? { database: { generateId: "serial" } }
        : {};
  const options = {
    ...defaults,
    ...baseRecord,
    emailAndPassword: defaults.emailAndPassword,
    session: sessionOptions,
    rateLimit: defaults.rateLimit,
    trustedOrigins: defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      ...databaseAdvanced,
      ...(defaults.advanced as Record<string, unknown>),
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    admin: {
      defaultRole: "user",
    },
    ...(input.organization !== false ? { organization: {} } : {}),
    ...(input.openApi !== false ? { openApi: {} } : {}),
    ...(input.emailOtp !== false
      ? {
          delivery: codesDeliveryConfig(TOOLS_ENV),
          emailOtp: {
            ...defaultEmailOtp(),
            sendVerificationOTP: { template: CODES_EMAIL_TEMPLATE },
          },
        }
      : {}),
    testUtils: { captureOTP: true },
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Tools User ${suffix}`,
          email: `tools-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const toolsProfile: Profile = makeToolsProfile({
  id: "tools",
  organization: true,
  emailOtp: true,
  openApi: true,
  additionalSessionField: true,
});

export const profile: Profile = toolsProfile;

export const toolsNoOrgProfile: Profile = makeToolsProfile({
  id: "tools-no-org",
  organization: false,
  emailOtp: false,
  openApi: false,
});

export const toolsMappedProfile: Profile = makeToolsProfile({
  id: "tools-mapped",
  base: mappingProfile("text", "renamed"),
  organization: true,
  emailOtp: false,
  openApi: false,
});

export const toolsUuidProfile: Profile = makeToolsProfile({
  id: "tools-uuid",
  base: mappingProfile("uuid", "default"),
  organization: true,
  emailOtp: false,
  openApi: false,
});

export const toolsSerialProfile: Profile = makeToolsProfile({
  id: "tools-serial",
  base: mappingProfile("serial", "default"),
  organization: true,
  emailOtp: false,
  openApi: false,
});
