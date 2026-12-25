import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const ENVELOPE_CURRENT_VERSION = 2;
export const ENVELOPE_PREVIOUS_VERSION = 1;
export const ENVELOPE_ROTATED_VERSION = 3;

export const ENVELOPE_CURRENT_SECRET =
  "synthetic-envelope-current-secret-0123456789abcdef";
export const ENVELOPE_PREVIOUS_SECRET =
  "synthetic-envelope-previous-secret-0123456789abcdef";
export const ENVELOPE_LEGACY_SECRET =
  "synthetic-envelope-legacy-secret-0123456789abcdef";
export const ENVELOPE_ROTATED_SECRET =
  "synthetic-envelope-rotated-secret-0123456789abcdef";
export const ENVELOPE_WRONG_SECRET =
  "synthetic-envelope-wrong-secret-0123456789abcdef";

export const ENVELOPE_PURPOSES = [
  "oauth-state-cookie",
  "oauth-proxy-state",
  "oauth-proxy-package",
  "oauth-proxy-profile",
  "oauth-link-session-token",
] as const;

function envelopeProfileFor(
  id: string,
  keys: Profile["keys"],
): Profile {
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

/// Matched key ring: current version 2, retained version 1, and a legacy
/// bare-hex fallback secret.
export const envelopesProfile: Profile = envelopeProfileFor("envelopes", {
  secret: ENVELOPE_CURRENT_SECRET,
  version: ENVELOPE_CURRENT_VERSION,
  previous: [
    {
      version: ENVELOPE_PREVIOUS_VERSION,
      secret: ENVELOPE_PREVIOUS_SECRET,
    },
  ],
  legacySecret: ENVELOPE_LEGACY_SECRET,
});

/// Plain single-secret profile (no versioned secrets array): upstream string
/// secret mode encrypts bare hex rather than an envelope.
export const envelopesPlainProfile: Profile = envelopeProfileFor(
  "envelopes-plain",
  { secret: ENVELOPE_CURRENT_SECRET },
);

/// Rotated key ring: current version 3 with versions 2 and 1 retained and a
/// legacy fallback secret.
export const envelopesRotatedProfile: Profile = envelopeProfileFor(
  "envelopes-rotated",
  {
    secret: ENVELOPE_ROTATED_SECRET,
    version: ENVELOPE_ROTATED_VERSION,
    previous: [
      {
        version: ENVELOPE_CURRENT_VERSION,
        secret: ENVELOPE_CURRENT_SECRET,
      },
      {
        version: ENVELOPE_PREVIOUS_VERSION,
        secret: ENVELOPE_PREVIOUS_SECRET,
      },
    ],
    legacySecret: ENVELOPE_LEGACY_SECRET,
  },
);

/// Version 2 current with no retained previous keys and no legacy fallback.
export const envelopesRetiredProfile: Profile = envelopeProfileFor(
  "envelopes-retired",
  {
    secret: ENVELOPE_CURRENT_SECRET,
    version: ENVELOPE_CURRENT_VERSION,
  },
);

export default envelopesProfile;
