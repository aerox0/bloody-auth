import { randomBytes } from "node:crypto";
import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const policyProfile: Profile = {
  ...defaultProfile,
  id: "policy",
  keys: {
    secret: randomBytes(32).toString("base64url"),
  },
  options: {
    ...defaultProfile.options,
    trustedOrigins: ["https://trusted.example.test"],
    rateLimit: {
      enabled: true,
      storage: "database",
      window: 10,
      max: 3,
    },
    advanced: {
      // The reference worker runs under NODE_ENV=test, where upstream would
      // otherwise skip origin checks unless this is explicit. Keep both peers
      // matched and enforcing origin/CSRF policy.
      disableOriginCheck: false,
      disableCSRFCheck: false,
      ipAddress: {
        trustedProxies: ["10.0.0.0/8"],
      },
    },
  },
};

export default policyProfile;
