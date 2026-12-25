import { randomBytes } from "node:crypto";
import type { Profile, ProfileOptions } from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

type CredentialsProfileInput = {
  id: string;
  minPasswordLength?: number;
  maxPasswordLength?: number;
  cookieCache?: boolean;
  originChecks?: boolean;
  base?: Profile;
};

function credentialsProfileFor(input: CredentialsProfileInput): Profile {
  const base = input.base ?? defaultProfile;
  const baseOptions = base.options as Record<string, unknown>;
  const baseSession =
    typeof baseOptions.session === "object" && baseOptions.session !== null
      ? (baseOptions.session as Record<string, unknown>)
      : {};
  const baseAdvanced =
    typeof baseOptions.advanced === "object" && baseOptions.advanced !== null
      ? (baseOptions.advanced as Record<string, unknown>)
      : {};
  const originChecks = input.originChecks === true;
  const options: Record<string, unknown> = {
    ...baseOptions,
    emailAndPassword: {
      enabled: true,
      autoSignIn: true,
      minPasswordLength: input.minPasswordLength ?? 8,
      maxPasswordLength: input.maxPasswordLength ?? 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    session: {
      ...baseSession,
      cookieCache: {
        enabled: input.cookieCache ?? true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    advanced: {
      ...baseAdvanced,
      // The required credentials snippet posts to /verify-password through the
      // shared cookie jar without an Origin header, so the default profile
      // disables origin/CSRF checks on both peers. credentialsOriginProfile
      // enables them for explicit origin-enforcement coverage.
      disableOriginCheck: !originChecks,
      disableCSRFCheck: !originChecks,
    },
  };
  if (baseOptions.rateLimit === undefined) {
    options.rateLimit = {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    };
  }
  return {
    ...base,
    id: input.id,
    keys: {
      secret: randomBytes(32).toString("base64url"),
    },
    options: options as ProfileOptions,
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Synthetic Credential ${suffix}`,
          email: `credential-${suffix}@example.test`,
          password: `synthetic-credential-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

/// Default credentials scenario profile: email/password enabled, compact
/// session cookie cache enabled, matched origin/CSRF disabled for the required
/// no-Origin direct/HTTP snippet.
export const credentialsProfile: Profile = credentialsProfileFor({
  id: "credentials",
});

/// Password length bounds variant: min 6, max 10 UTF-16 code units.
export const credentialsBoundsProfile: Profile = credentialsProfileFor({
  id: "credentials-bounds",
  minPasswordLength: 6,
  maxPasswordLength: 10,
});

/// Explicit origin and CSRF enforcement variant (both peers enabled).
export const credentialsOriginProfile: Profile = credentialsProfileFor({
  id: "credentials-origin",
  originChecks: true,
});

/// Renamed schema/table/column mapping with public and hidden additional
/// fields on user/account/session models.
export const credentialsMappedProfile: Profile = credentialsProfileFor({
  id: "credentials-mapped",
  base: mappingProfile("text", "renamed"),
});

/// UUID identifier strategy with mapped additional fields.
export const credentialsUuidProfile: Profile = credentialsProfileFor({
  id: "credentials-uuid",
  base: mappingProfile("uuid", "default"),
});

/// Session cookie cache disabled variant.
export const credentialsCacheOffProfile: Profile = credentialsProfileFor({
  id: "credentials-cache-off",
  cookieCache: false,
});

export default credentialsProfile;
