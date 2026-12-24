import { randomBytes } from "node:crypto";
import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const refreshProfile: Profile = {
  ...defaultProfile,
  id: "refresh",
  keys: {
    secret: randomBytes(32).toString("base64url"),
  },
  options: {
    ...defaultProfile.options,
    trustedOrigins: ["https://trusted.example.test"],
    rateLimit: {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    },
    emailAndPassword: {
      enabled: true,
      // Registration on one peer must not issue a session so sign-in on the
      // other peer is the operation that mints the first session.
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
      deferSessionRefresh: false,
      disableSessionRefresh: false,
      cookieCache: { enabled: false },
    },
    advanced: {
      // The reference worker runs under NODE_ENV=test, where upstream would
      // otherwise skip origin checks unless this is explicit. Keep both peers
      // matched and enforcing origin/CSRF policy.
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  },
};

export default refreshProfile;
