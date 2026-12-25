import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileDeliveryConfig,
  ProfileEffects,
  ProfileHookFixture,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const USER_LIFECYCLE_DELETE_TEMPLATE = "email.delete_account";
export const USER_LIFECYCLE_DELETE_EFFECT = "email.delete_account";
export const USER_LIFECYCLE_BEFORE_HOOK = "user.delete.before";
export const USER_LIFECYCLE_AFTER_HOOK = "user.delete.after";
export const USER_LIFECYCLE_VETO_CREATE_HOOK = "verification.create.before";
export const USER_LIFECYCLE_VETO_CREATE_VALUE = "cfg_user-1";

export const USER_LIFECYCLE_ENV = {
  emailUrl: "BLOOD_TEST_USER_LIFECYCLE_EMAIL_URL",
  emailToken: "BLOOD_TEST_USER_LIFECYCLE_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_USER_LIFECYCLE_CA_FILE",
} as const;

export const USER_LIFECYCLE_FAILURE_ENV = {
  emailUrl: "BLOOD_TEST_USER_LIFECYCLE_FAIL_EMAIL_URL",
  emailToken: "BLOOD_TEST_USER_LIFECYCLE_FAIL_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_USER_LIFECYCLE_FAIL_CA_FILE",
} as const;

type UserLifecycleEnvNames = {
  emailUrl: string;
  emailToken: string;
  trustRoots: string;
};

export function userLifecycleDeliveryConfig(
  env: UserLifecycleEnvNames,
  timeoutMs = 1000,
): ProfileDeliveryConfig {
  return {
    allowPrivateIps: true,
    trustRootsEnv: env.trustRoots,
    email: {
      urlEnv: env.emailUrl,
      tokenEnv: env.emailToken,
      timeoutMs,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: USER_LIFECYCLE_DELETE_TEMPLATE,
        channel: "email",
        body: "Delete {{name}} ({{email}}) at {{url:link}} token {{url:token}}",
        link: "https://example.test/delete?token={{url:token}}",
      },
    ],
  };
}

function userLifecycleHooks(
  options: {
    beforeVetoValue?: string;
    afterVetoValue?: string;
    includeVerificationVeto?: boolean;
  } = {},
): ProfileEffects["hooks"] {
  const hooks: ProfileHookFixture[] = [
    {
      hook: "user.delete.before",
      name: USER_LIFECYCLE_BEFORE_HOOK,
      ...(options.beforeVetoValue !== undefined
        ? { vetoValue: options.beforeVetoValue }
        : {}),
    },
    {
      hook: "user.delete.after",
      name: USER_LIFECYCLE_AFTER_HOOK,
      ...(options.afterVetoValue !== undefined
        ? { vetoValue: options.afterVetoValue }
        : {}),
    },
  ];
  if (options.includeVerificationVeto) {
    hooks.push({
      hook: "verification.create.before",
      name: USER_LIFECYCLE_VETO_CREATE_HOOK,
      vetoValue: USER_LIFECYCLE_VETO_CREATE_VALUE,
    });
  }
  return hooks;
}

function deleteDeliveryFixture() {
  return {
    delivery: "deleteAccountVerification" as const,
    name: USER_LIFECYCLE_DELETE_EFFECT,
    channel: "email" as const,
    template: USER_LIFECYCLE_DELETE_TEMPLATE,
  };
}

function baseLifecycleOptions(base: Profile = defaultProfile): Record<string, unknown> {
  const baseOptions = base.options as Record<string, unknown>;
  const baseUser =
    typeof baseOptions.user === "object" && baseOptions.user !== null
      ? (baseOptions.user as Record<string, unknown>)
      : {};
  const baseSession =
    typeof baseOptions.session === "object" && baseOptions.session !== null
      ? (baseOptions.session as Record<string, unknown>)
      : {};
  const baseAdvanced =
    typeof baseOptions.advanced === "object" && baseOptions.advanced !== null
      ? (baseOptions.advanced as Record<string, unknown>)
      : {};
  return {
    ...baseOptions,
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
    user: {
      ...baseUser,
      additionalFields: {
        ...((baseUser.additionalFields as Record<string, unknown> | undefined) ??
          {}),
        ...(baseUser.additionalFields === undefined
          ? {
              publicNote: {
                type: "string",
                required: false,
                input: true,
                returned: true,
              },
              internal: {
                type: "string",
                required: false,
                input: false,
                returned: false,
                defaultValue: "internal-default",
              },
            }
          : {}),
      },
    },
    session: {
      ...baseSession,
      expiresIn: 3600,
      updateAge: 300,
      freshAge: 60,
      cookieCache: {
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
      additionalFields: {
        ...((baseSession.additionalFields as
          | Record<string, unknown>
          | undefined) ?? {}),
        theme: {
          type: "string",
          required: false,
          input: true,
          returned: true,
          defaultValue: "light",
          ...(base.schema === "auth_alt" ? { fieldName: "session_theme" } : {}),
        },
        sessionInternal: {
          type: "string",
          required: false,
          input: false,
          returned: false,
          defaultValue: "session-hidden",
          ...(base.schema === "auth_alt"
            ? { fieldName: "session_internal" }
            : {}),
        },
      },
    },
    advanced: {
      ...baseAdvanced,
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  };
}

function lifecycleProfileFor(input: {
  id: string;
  base?: Profile;
  deleteEnabled?: boolean;
  deleteTokenExpiresIn?: number;
  cookieCache?: boolean;
  delivery?: ProfileDeliveryConfig;
  hooks?: ProfileEffects["hooks"];
  deliveries?: ProfileEffects["deliveries"];
  extraUser?: Record<string, unknown>;
  extraSession?: Record<string, unknown>;
  extraOptions?: Record<string, unknown>;
}): Profile {
  const base = input.base ?? defaultProfile;
  const options = baseLifecycleOptions(base);
  const baseUser = options.user as Record<string, unknown>;
  const baseSession = options.session as Record<string, unknown>;
  const baseCookieCache = baseSession.cookieCache as Record<string, unknown>;
  options.user = {
    ...baseUser,
    ...(input.extraUser ?? {}),
    deleteUser: {
      enabled: input.deleteEnabled ?? true,
      ...(input.deleteTokenExpiresIn !== undefined
        ? { deleteTokenExpiresIn: input.deleteTokenExpiresIn }
        : {}),
    },
  };
  options.session = {
    ...baseSession,
    ...(input.extraSession ?? {}),
    cookieCache: {
      ...baseCookieCache,
      enabled: input.cookieCache ?? true,
    },
  };
  if (input.extraOptions !== undefined) {
    Object.assign(options, input.extraOptions);
  }
  const effects: ProfileEffects = {};
  if (input.hooks !== undefined) effects.hooks = input.hooks;
  if (input.deliveries !== undefined) effects.deliveries = input.deliveries;
  const hasEffects = effects.hooks !== undefined || effects.deliveries !== undefined;
  return {
    ...base,
    id: input.id,
    keys: {
      secret: randomBytes(32).toString("base64url"),
    },
    options: options as Profile["options"],
    ...(input.delivery !== undefined ? { delivery: input.delivery } : {}),
    ...(hasEffects ? { effects } : {}),
  } as Profile;
}

/// Default user_lifecycle scenario profile: delete enabled with mailed
/// verification callback, hooks, compact session cache, user/session
/// additional fields and explicit origin checks.
export const userLifecycleProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle",
  delivery: userLifecycleDeliveryConfig(USER_LIFECYCLE_ENV),
  hooks: userLifecycleHooks(),
  deliveries: [deleteDeliveryFixture()],
});

/// Configured delete token lifetime (120 seconds).
export const userLifecycleConfiguredExpiryProfile: Profile =
  lifecycleProfileFor({
    id: "user-lifecycle-expiry",
    deleteTokenExpiresIn: 120,
    delivery: userLifecycleDeliveryConfig(USER_LIFECYCLE_ENV),
    hooks: userLifecycleHooks(),
    deliveries: [deleteDeliveryFixture()],
  });

/// Immediate deletion profile (no sendDeleteAccountVerification callback) with
/// hooks, used for password/freshness/cascade/rollback coverage.
export const userLifecycleImmediateProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-immediate",
  hooks: userLifecycleHooks(),
});

/// Delete feature disabled (both POST /delete-user and callback 404).
export const userLifecycleDisabledProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-disabled",
  deleteEnabled: false,
});

/// Cookie cache disabled variant.
export const userLifecycleCacheOffProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-cache-off",
  cookieCache: false,
  delivery: userLifecycleDeliveryConfig(USER_LIFECYCLE_ENV),
  hooks: userLifecycleHooks(),
  deliveries: [deleteDeliveryFixture()],
});

/// freshAge = 0 variant: deletion skips the freshness check.
export const userLifecycleNoFreshProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-no-fresh",
  extraSession: { freshAge: 0 },
});

/// Large additional fields + account_data cookie to force chunked cache cookies
/// whose chunk expiry is asserted on deletion.
export const userLifecycleChunkedProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-chunked",
  extraOptions: {
    account: { storeAccountCookie: true },
  },
});

/// beforeDelete veto fixture keyed on the user's email address.
export const USER_LIFECYCLE_BEFORE_VETO_EMAIL = "delete-veto@example.test";
export const userLifecycleVetoProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-veto",
  hooks: userLifecycleHooks({
    beforeVetoValue: USER_LIFECYCLE_BEFORE_VETO_EMAIL,
  }),
});

/// afterDelete failure fixture keyed on the user's email address.
export const USER_LIFECYCLE_AFTER_FAIL_EMAIL =
  "delete-after-fail@example.test";
export const userLifecycleAfterFailProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-after-fail",
  hooks: userLifecycleHooks({
    afterVetoValue: USER_LIFECYCLE_AFTER_FAIL_EMAIL,
  }),
});

/// Delivery provider returns 503; delete-user request still returns success,
/// keeps the saved token and emits no delivery effect.
export const userLifecycleFailureProfile: Profile = lifecycleProfileFor({
  id: "user-lifecycle-failure",
  delivery: userLifecycleDeliveryConfig(USER_LIFECYCLE_FAILURE_ENV),
  hooks: userLifecycleHooks(),
  deliveries: [deleteDeliveryFixture()],
});

/// Renamed schema/tables/columns with public user/session additional fields
/// and hidden fields preserved.
export const userLifecycleMappedProfile: Profile = (() => {
  const base = mappingProfile("text", "renamed");
  return lifecycleProfileFor({
    id: "user-lifecycle-mapped",
    base,
    delivery: userLifecycleDeliveryConfig(USER_LIFECYCLE_ENV),
    hooks: userLifecycleHooks(),
    deliveries: [deleteDeliveryFixture()],
  });
})();

/// UUID identifier strategy for user/account/session/verification rows.
export const userLifecycleUuidProfile: Profile = (() => {
  const base = mappingProfile("uuid", "default");
  return lifecycleProfileFor({
    id: "user-lifecycle-uuid",
    base,
    delivery: userLifecycleDeliveryConfig(USER_LIFECYCLE_ENV),
    hooks: userLifecycleHooks(),
    deliveries: [deleteDeliveryFixture()],
  });
})();

/// Deterministic configured IDs plus verification.create.before veto keyed on
/// the first user's deterministic id (`cfg_user-1`).
export const userLifecycleVetoCreateProfile: Profile = (() => {
  const base = mappingProfile("configured", "default");
  return lifecycleProfileFor({
    id: "user-lifecycle-veto-create",
    base,
    delivery: userLifecycleDeliveryConfig(USER_LIFECYCLE_ENV),
    hooks: userLifecycleHooks({ includeVerificationVeto: true }),
    deliveries: [deleteDeliveryFixture()],
  });
})();

export default userLifecycleProfile;
