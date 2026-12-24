import { randomBytes } from "node:crypto";
import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const signupProfile: Profile = {
  ...defaultProfile,
  id: "signup",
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
      autoSignIn: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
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

export default signupProfile;
