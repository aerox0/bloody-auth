import type { BetterAuthOptions } from "better-auth";

export type SyntheticKeys = {
  secret: string;
};

export type ProfileFixture = {
  user: {
    name: string;
    email: string;
    password: string;
  };
};

export type ProfileOptions = Omit<
  BetterAuthOptions,
  | "database"
  | "baseURL"
  | "basePath"
  | "secret"
  | "secrets"
  | "secondaryStorage"
>;

export type Profile = {
  id: string;
  origin: string;
  basePath: string;
  schema: string;
  keys: SyntheticKeys;
  options: ProfileOptions;
  fixture: () => ProfileFixture;
};

export type ReferenceProfile = Omit<Profile, "fixture">;

export const CORE_TABLES = [
  "account",
  "session",
  "user",
  "verification",
] as const;

export function referenceProfile(profile: Profile): ReferenceProfile {
  return {
    id: profile.id,
    origin: profile.origin,
    basePath: profile.basePath,
    schema: profile.schema,
    keys: { ...profile.keys },
    options: profile.options,
  };
}

export function referenceAuthOptions(
  profile: ReferenceProfile,
  database: unknown,
): Record<string, unknown> {
  return {
    ...profile.options,
    baseURL: profile.origin,
    basePath: profile.basePath,
    secret: profile.keys.secret,
    trustedOrigins: [profile.origin],
    database,
  };
}
