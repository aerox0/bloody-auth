import { randomBytes } from "node:crypto";
import type { Profile } from "../harness/profile.js";

export const defaultProfile: Profile = {
  id: "default",
  origin: "http://127.0.0.1:4317",
  basePath: "/api/auth",
  schema: "public",
  keys: {
    secret: randomBytes(32).toString("base64url"),
  },
  options: {
    emailAndPassword: { enabled: true },
    // Text IDs are Better Auth's default: advanced.database.generateId stays unset.
    session: { cookieCache: { enabled: false } },
    logger: { disabled: true },
    telemetry: { enabled: false },
  },
  fixture: () => {
    const id = randomBytes(8).toString("hex");
    return {
      user: {
        name: `Synthetic User ${id}`,
        email: `synthetic-${id}@example.test`,
        password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
      },
    };
  },
};
