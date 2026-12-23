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

export type ProfileHookFixture = {
  hook: "user.create.after";
  name: string;
};

export type ProfileDeliveryFixture = {
  delivery: "emailVerification";
  name: string;
  channel: "email";
};

export type ProfileEffects = {
  hooks?: readonly ProfileHookFixture[];
  deliveries?: readonly ProfileDeliveryFixture[];
};

export type Profile = {
  id: string;
  origin: string;
  basePath: string;
  schema: string;
  keys: SyntheticKeys;
  options: ProfileOptions;
  effects?: ProfileEffects;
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
  const reference: ReferenceProfile = {
    id: profile.id,
    origin: profile.origin,
    basePath: profile.basePath,
    schema: profile.schema,
    keys: { ...profile.keys },
    options: profile.options,
  };
  if (profile.effects) {
    const effects: ProfileEffects = {};
    if (profile.effects.hooks) {
      effects.hooks = profile.effects.hooks.map((hook) => ({ ...hook }));
    }
    if (profile.effects.deliveries) {
      effects.deliveries = profile.effects.deliveries.map((delivery) => ({
        ...delivery,
      }));
    }
    reference.effects = effects;
  }
  return reference;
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
