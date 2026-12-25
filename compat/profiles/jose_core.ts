import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const JOSE_CURRENT_VERSION = 2;
export const JOSE_PREVIOUS_VERSION = 1;
export const JOSE_ROTATED_VERSION = 3;

export const JOSE_CURRENT_SECRET =
  "synthetic-jose-current-secret-0123456789abcdef";
export const JOSE_PREVIOUS_SECRET =
  "synthetic-jose-previous-secret-0123456789abcdef";
export const JOSE_LEGACY_SECRET =
  "synthetic-jose-legacy-secret-0123456789abcdef";
export const JOSE_ROTATED_SECRET =
  "synthetic-jose-rotated-secret-0123456789abcdef";
export const JOSE_WRONG_SECRET =
  "synthetic-jose-wrong-secret-0123456789abcdef";

/// Upstream cookie-cache JWE salts are fixed per artifact family.
export const JOSE_SESSION_SALT = "better-auth-session";
export const JOSE_ACCOUNT_SALT = "better-auth-account";

function joseProfileFor(id: string, keys: Profile["keys"]): Profile {
  return {
    ...defaultProfile,
    id,
    keys,
    options: {
      ...defaultProfile.options,
      advanced: {
        disableOriginCheck: false,
        disableCSRFCheck: false,
      },
    },
  };
}

/// Matched key ring: current version 2, retained version 1, and legacy
/// single-secret fallback. Used for JWT signing/verification and JWE
/// encode/decode including retired/unknown/absent kid behavior.
export const joseCoreProfile: Profile = joseProfileFor("jose-core", {
  secret: JOSE_CURRENT_SECRET,
  version: JOSE_CURRENT_VERSION,
  previous: [
    {
      version: JOSE_PREVIOUS_VERSION,
      secret: JOSE_PREVIOUS_SECRET,
    },
  ],
  legacySecret: JOSE_LEGACY_SECRET,
});

/// Rotated key ring: current version 3 with versions 2 and 1 retained and the
/// legacy fallback secret.
export const joseRotatedProfile: Profile = joseProfileFor("jose-rotated", {
  secret: JOSE_ROTATED_SECRET,
  version: JOSE_ROTATED_VERSION,
  previous: [
    {
      version: JOSE_CURRENT_VERSION,
      secret: JOSE_CURRENT_SECRET,
    },
    {
      version: JOSE_PREVIOUS_VERSION,
      secret: JOSE_PREVIOUS_SECRET,
    },
  ],
  legacySecret: JOSE_LEGACY_SECRET,
});

/// Retired key ring: current version 2 only, no retained previous or legacy
/// secrets, so previous/legacy kids and keys must fail closed.
export const joseRetiredProfile: Profile = joseProfileFor("jose-retired", {
  secret: JOSE_CURRENT_SECRET,
  version: JOSE_CURRENT_VERSION,
});

/// Plain single-secret profile (no versioned secrets array): upstream string
/// secret mode uses the same single secret for JWE HKDF and JWT HS256.
export const josePlainProfile: Profile = joseProfileFor("jose-plain", {
  secret: JOSE_CURRENT_SECRET,
});

export default joseCoreProfile;
