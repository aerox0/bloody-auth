import { randomBytes } from "node:crypto";
import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const hostsProfile: Profile = {
  ...defaultProfile,
  id: "hosts",
  keys: {
    secret: randomBytes(32).toString("base64url"),
  },
};

export default hostsProfile;
