import { randomBytes } from "node:crypto";
import type { Profile, ProfileDeliveryConfig } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const EMAIL_LINKS_VERIFICATION_TEMPLATE = "email.verification";
export const EMAIL_LINKS_CONFIRMATION_TEMPLATE =
  "email.change_email_confirmation";
export const EMAIL_LINKS_VERIFICATION_EFFECT = "email.verification";
export const EMAIL_LINKS_CONFIRMATION_EFFECT = "email.change_email_confirmation";
export const EMAIL_LINKS_BEFORE_HOOK = "email.verification.before";
export const EMAIL_LINKS_AFTER_HOOK = "email.verification.after";

export const EMAIL_LINKS_ENV = {
  emailUrl: "BLOOD_TEST_EMAIL_LINKS_EMAIL_URL",
  emailToken: "BLOOD_TEST_EMAIL_LINKS_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_EMAIL_LINKS_CA_FILE",
} as const;

export const EMAIL_LINKS_FAILURE_ENV = {
  emailUrl: "BLOOD_TEST_EMAIL_LINKS_FAIL_EMAIL_URL",
  emailToken: "BLOOD_TEST_EMAIL_LINKS_FAIL_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_EMAIL_LINKS_FAIL_CA_FILE",
} as const;

type EmailLinksEnvNames = {
  emailUrl: string;
  emailToken: string;
  trustRoots: string;
};

export function emailLinksDeliveryConfig(
  env: EmailLinksEnvNames,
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
        name: EMAIL_LINKS_VERIFICATION_TEMPLATE,
        channel: "email",
        body: "Verify {{name}} at {{url:link}} ({{url:token}})",
        link: "https://example.test/verify?token={{url:token}}",
      },
      {
        name: EMAIL_LINKS_CONFIRMATION_TEMPLATE,
        channel: "email",
        body: "Confirm {{name}} from {{recipient}} to {{newEmail}} at {{url:link}}",
        link: "https://example.test/confirm?token={{url:token}}&email={{url:newEmail}}",
      },
    ],
  };
}

function baseOptions(): Record<string, unknown> {
  return {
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
    session: {
      cookieCache: {
        enabled: true,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
  };
}

function emailLinksProfileFor(input: {
  id: string;
  env: EmailLinksEnvNames;
  options: Record<string, unknown>;
  nodeEnv?: "test" | "production";
  delivery?: ProfileDeliveryConfig;
  effects?: Profile["effects"];
}): Profile {
  return {
    ...defaultProfile,
    id: input.id,
    keys: {
      secret: randomBytes(32).toString("base64url"),
    },
    options: input.options as Profile["options"],
    delivery: input.delivery ?? emailLinksDeliveryConfig(input.env),
    effects: input.effects,
    ...(input.nodeEnv !== undefined ? { nodeEnv: input.nodeEnv } : {}),
  } as Profile;
}

const emailVerificationEffects: Profile["effects"] = {
  hooks: [
    { hook: "emailVerification.before", name: EMAIL_LINKS_BEFORE_HOOK },
    { hook: "emailVerification.after", name: EMAIL_LINKS_AFTER_HOOK },
  ],
  deliveries: [
    {
      delivery: "emailVerification",
      name: EMAIL_LINKS_VERIFICATION_EFFECT,
      channel: "email",
      template: EMAIL_LINKS_VERIFICATION_TEMPLATE,
    },
    {
      delivery: "changeEmailConfirmation",
      name: EMAIL_LINKS_CONFIRMATION_EFFECT,
      channel: "email",
      template: EMAIL_LINKS_CONFIRMATION_TEMPLATE,
    },
  ],
};

/// Default email_links scenario profile: verification delivery on sign-up,
/// before/after hooks, confirmation-based change-email flow, and compact
/// session cookie cache so refreshed session cookies can be asserted.
export const emailLinksProfile: Profile = emailLinksProfileFor({
  id: "email-links",
  env: EMAIL_LINKS_ENV,
  options: {
    ...baseOptions(),
    emailVerification: {
      enabled: true,
      expiresIn: 3600,
      sendOnSignUp: true,
      sendOnSignIn: false,
      autoSignInAfterVerification: false,
    },
    user: {
      changeEmail: {
        enabled: true,
        updateEmailWithoutVerification: false,
      },
    },
  },
  effects: emailVerificationEffects,
});

/// Unverified-address update flow without confirmation callback, plus a
/// customized default error page.
export const emailLinksUpdateProfile: Profile = emailLinksProfileFor({
  id: "email-links-update",
  env: EMAIL_LINKS_ENV,
  options: {
    ...baseOptions(),
    emailVerification: {
      enabled: true,
      expiresIn: 1800,
      sendOnSignUp: false,
      sendOnSignIn: false,
      autoSignInAfterVerification: true,
    },
    user: {
      changeEmail: {
        enabled: true,
        updateEmailWithoutVerification: true,
      },
    },
    onAPIError: {
      customizeDefaultErrorPage: {
        colors: {
          background: "#101820",
          foreground: "#f5f5f5",
          primary: "#00aa88",
          primaryForeground: "#ffffff",
          mutedForeground: "#999999",
          border: "#334455",
          destructive: "#cc3344",
          titleBorder: "#abcdef",
          titleColor: "#ffeedd",
          gridColor: "#223344",
          cardBackground: "#1a2430",
          cornerBorder: "#8899aa",
        },
        size: {
          radiusSm: "4px",
          radiusMd: "6px",
          radiusLg: "8px",
          textSm: "0.8rem",
          text2xl: "1.4rem",
          text4xl: "2rem",
          text6xl: "2.5rem",
        },
        font: {
          defaultFamily: "Georgia, serif",
          monoFamily: "Menlo, monospace",
        },
        disableTitleBorder: true,
        disableCornerDecorations: true,
        disableBackgroundGrid: true,
      },
    },
  },
  effects: {
    hooks: emailVerificationEffects!.hooks!,
    deliveries: [
      {
        delivery: "emailVerification",
        name: EMAIL_LINKS_VERIFICATION_EFFECT,
        channel: "email",
        template: EMAIL_LINKS_VERIFICATION_TEMPLATE,
      },
    ],
  },
});

/// Sign-in verification delivery and automatic sign-in after verification.
export const emailLinksSignInProfile: Profile = emailLinksProfileFor({
  id: "email-links-signin",
  env: EMAIL_LINKS_ENV,
  options: {
    ...baseOptions(),
    emailAndPassword: {
      enabled: true,
      autoSignIn: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: true,
    },
    emailVerification: {
      enabled: true,
      expiresIn: 120,
      sendOnSignIn: true,
      autoSignInAfterVerification: true,
    },
    user: {
      changeEmail: {
        enabled: true,
        updateEmailWithoutVerification: false,
      },
    },
  },
  effects: {
    hooks: emailVerificationEffects!.hooks!,
    deliveries: [
      {
        delivery: "emailVerification",
        name: EMAIL_LINKS_VERIFICATION_EFFECT,
        channel: "email",
        template: EMAIL_LINKS_VERIFICATION_TEMPLATE,
      },
    ],
  },
});

/// Error URL redirect, disabled change-email, and email verification enabled
/// without a configured send callback.
export const emailLinksErrorURLProfile: Profile = emailLinksProfileFor({
  id: "email-links-error-url",
  env: EMAIL_LINKS_ENV,
  options: {
    ...baseOptions(),
    emailVerification: {
      enabled: true,
      expiresIn: 3600,
      sendOnSignUp: true,
      sendOnSignIn: false,
      autoSignInAfterVerification: false,
    },
    user: {
      changeEmail: {
        enabled: false,
      },
    },
    onAPIError: {
      errorURL: "https://trusted.example.test/error-page?existing=1#frag",
    },
  },
  effects: {
    hooks: emailVerificationEffects!.hooks!,
    deliveries: [],
  },
});

/// Production mode default error page redirect (no customization).
export const emailLinksProductionProfile: Profile = emailLinksProfileFor({
  id: "email-links-production",
  env: EMAIL_LINKS_ENV,
  options: {
    ...baseOptions(),
    emailVerification: {
      enabled: true,
      expiresIn: 3600,
      sendOnSignUp: false,
      sendOnSignIn: false,
      autoSignInAfterVerification: false,
    },
    user: {
      changeEmail: {
        enabled: true,
      },
    },
  },
  nodeEnv: "production",
  effects: {
    hooks: emailVerificationEffects!.hooks!,
    deliveries: [
      {
        delivery: "emailVerification",
        name: EMAIL_LINKS_VERIFICATION_EFFECT,
        channel: "email",
        template: EMAIL_LINKS_VERIFICATION_TEMPLATE,
      },
    ],
  },
});

/// Delivery provider failure profile: all email delivery attempts fail with
/// 503 while account and verification endpoints keep their upstream behavior.
export const emailLinksFailureProfile: Profile = emailLinksProfileFor({
  id: "email-links-failure",
  env: EMAIL_LINKS_FAILURE_ENV,
  options: {
    ...baseOptions(),
    emailAndPassword: {
      enabled: true,
      autoSignIn: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: false,
    },
    emailVerification: {
      enabled: true,
      expiresIn: 3600,
      sendOnSignUp: true,
      sendOnSignIn: true,
      autoSignInAfterVerification: false,
    },
    user: {
      changeEmail: {
        enabled: true,
        updateEmailWithoutVerification: false,
      },
    },
  },
  effects: {
    hooks: emailVerificationEffects!.hooks!,
    deliveries: [
      {
        delivery: "emailVerification",
        name: EMAIL_LINKS_VERIFICATION_EFFECT,
        channel: "email",
        template: EMAIL_LINKS_VERIFICATION_TEMPLATE,
      },
    ],
  },
});

/// Matched upstream emailVerification options with no send callback and no
/// delivery configuration: sends are no-ops, the send endpoint is disabled and
/// change-email reports the availability error.
export const emailLinksNoDeliveryProfile: Profile = {
  ...defaultProfile,
  id: "email-links-no-delivery",
  keys: {
    secret: randomBytes(32).toString("base64url"),
  },
  options: {
    ...baseOptions(),
    emailAndPassword: {
      enabled: true,
      autoSignIn: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      disableSignUp: false,
      requireEmailVerification: true,
    },
    emailVerification: {
      sendOnSignUp: true,
      sendOnSignIn: true,
    },
    user: {
      changeEmail: {
        enabled: true,
      },
    },
  } as Profile["options"],
};

export default emailLinksProfile;
