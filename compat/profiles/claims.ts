import type { Profile, ProfileEffects } from "../harness/profile.js";
import { mappingProfile } from "./mappings.js";

export const VERIFICATION_VETO_CREATE_VALUE =
  "synthetic-verification-veto-create";
export const VERIFICATION_VETO_DELETE_VALUE =
  "synthetic-verification-veto-delete";
export const VERIFICATION_CREATE_AFTER_HOOK = "verification.create.after";
export const VERIFICATION_DELETE_AFTER_HOOK = "verification.delete.after";
export const CLAIMS_CUSTOM_SALT = "synthetic-claims-salt";

const verificationEffects: ProfileEffects = {
  hooks: [
    {
      hook: "verification.create.before",
      name: "verification.create.before",
      vetoValue: VERIFICATION_VETO_CREATE_VALUE,
    },
    {
      hook: "verification.create.after",
      name: VERIFICATION_CREATE_AFTER_HOOK,
    },
    {
      hook: "verification.delete.before",
      name: "verification.delete.before",
      vetoValue: VERIFICATION_VETO_DELETE_VALUE,
    },
    {
      hook: "verification.delete.after",
      name: VERIFICATION_DELETE_AFTER_HOOK,
    },
  ],
};

type VerificationOptions = {
  storeInDatabase?: boolean;
  disableCleanup?: boolean;
  storeIdentifier?: unknown;
};

function withVerification(
  base: Profile,
  id: string,
  verification: VerificationOptions,
): Profile {
  const options = base.options as Record<string, unknown>;
  const existing = (options.verification ?? {}) as Record<string, unknown>;
  return {
    ...base,
    id,
    options: {
      ...options,
      verification: {
        ...existing,
        storeInDatabase: true,
        disableCleanup: false,
        storeIdentifier: "plain",
        ...verification,
      },
    } as Profile["options"],
    effects: verificationEffects,
  };
}

/// Claims scenario profile: renamed PostgreSQL schema/tables/columns and
/// verification additional fields so storage paths must be config-aware.
export const claimsProfile: Profile = withVerification(
  mappingProfile("text", "renamed"),
  "claims",
  {},
);

/// Default physical names and plain identifier storage.
export const claimsDefaultProfile: Profile = withVerification(
  mappingProfile("text", "default"),
  "claims-default",
  {},
);

/// Hashed default identifier storage with plain and serializable custom hasher
/// prefix overrides.
export const claimsIdentifierProfile: Profile = withVerification(
  mappingProfile("text", "default"),
  "claims-identifier",
  {
    storeIdentifier: {
      default: "hashed",
      overrides: {
        "plain-prefix:": "plain",
        "custom-prefix:": {
          fixture: "salted-sha256-hex",
          salt: CLAIMS_CUSTOM_SALT,
        },
      },
    },
  },
);

/// Cleanup disabled: expired rows are neither swept nor deleted on lookup.
export const claimsDisableCleanupProfile: Profile = withVerification(
  mappingProfile("text", "renamed"),
  "claims-disable-cleanup",
  {
    disableCleanup: true,
  },
);

export default claimsProfile;
