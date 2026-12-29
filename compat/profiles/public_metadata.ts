import { randomBytes } from "node:crypto";
import type { Profile, ProfileOptions } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

function basePublicMetadataOptions(overrides?: {
  userAdditionalFields?: NonNullable<ProfileOptions["user"]>["additionalFields"];
}): ProfileOptions {
  return {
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
      expiresIn: 3600,
      updateAge: 300,
      freshAge: 60,
      cookieCache: {
        enabled: false,
        strategy: "compact",
        maxAge: 300,
        version: "1",
        refreshCache: false,
      },
    },
    ...(overrides?.userAdditionalFields
      ? {
          user: {
            additionalFields: overrides.userAdditionalFields,
          },
        }
      : {}),
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
    },
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function makeProfile(
  id: string,
  extra: Partial<Profile>,
  optionOverrides?: Parameters<typeof basePublicMetadataOptions>[0],
): Profile {
  const secret = `synthetic-${id}-${randomBytes(16).toString("hex")}`;
  return {
    id,
    origin: "http://127.0.0.1:0",
    basePath: "/api/auth",
    schema: "public",
    keys: { secret },
    options: basePublicMetadataOptions(optionOverrides),
    ...extra,
    fixture() {
      return defaultProfile.fixture();
    },
  };
}

const BASE_TRANSLATIONS = {
  en: {
    INVALID_EMAIL_OR_PASSWORD: "Invalid email or password",
    USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL:
      "User already exists. Use another email.",
    UNAUTHORIZED: "Unauthorized",
    INVALID_PASSWORD: "Invalid password",
    INVALID_ORIGIN: "Invalid origin",
    ACCOUNT_NOT_FOUND: "Account not found",
  },
  fr: {
    INVALID_EMAIL_OR_PASSWORD: "Refusé",
    USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL: "Utilisateur déjà existant",
    UNAUTHORIZED: "Non autorisé",
    INVALID_PASSWORD: "Mot de passe invalide",
    INVALID_ORIGIN: "Origine invalide",
    ACCOUNT_NOT_FOUND: "Compte introuvable",
  },
  de: {
    INVALID_EMAIL_OR_PASSWORD: "Ungültige Anmeldedaten",
    UNAUTHORIZED: "Nicht autorisiert",
    ACCOUNT_NOT_FOUND: "Konto nicht gefunden",
  },
};

export const publicMetadataProfile: Profile = makeProfile("public-metadata", {
  i18n: {
    translations: BASE_TRANSLATIONS,
    defaultLocale: "en",
    detection: ["header", "cookie"],
    localeCookie: "locale",
  },
  openApi: {},
});

export const publicMetadataCookieFirstProfile: Profile = makeProfile(
  "public-metadata-cookie-first",
  {
    i18n: {
      translations: BASE_TRANSLATIONS,
      defaultLocale: "en",
      detection: ["cookie", "header"],
      localeCookie: "lang",
    },
    openApi: {
      path: "/docs",
      theme: "moon",
      nonce: "csp-nonce-task63",
    },
  },
);

export const publicMetadataSessionProfile: Profile = makeProfile(
  "public-metadata-session",
  {
    i18n: {
      translations: BASE_TRANSLATIONS,
      defaultLocale: "en",
      detection: ["session", "header"],
      userLocaleField: "locale",
    },
    openApi: {
      disableDefaultReference: true,
    },
  },
  {
    userAdditionalFields: {
      locale: {
        type: "string",
        required: false,
      },
    },
  },
);

export const publicMetadataCallbackHeaderProfile: Profile = makeProfile(
  "public-metadata-callback-header",
  {
    i18n: {
      translations: BASE_TRANSLATIONS,
      defaultLocale: "en",
      detection: ["callback", "header"],
      callback: { kind: "header", name: "X-Custom-Locale" },
    },
    openApi: {},
  },
);

export const publicMetadataCallbackFixedProfile: Profile = makeProfile(
  "public-metadata-callback-fixed",
  {
    i18n: {
      translations: BASE_TRANSLATIONS,
      defaultLocale: "en",
      detection: ["callback"],
      callback: { kind: "fixed", locale: "fr" },
    },
  },
);

export const publicMetadataCallbackQueryProfile: Profile = makeProfile(
  "public-metadata-callback-query",
  {
    i18n: {
      translations: BASE_TRANSLATIONS,
      defaultLocale: "en",
      detection: ["callback", "header"],
      callback: { kind: "query", name: "lang" },
    },
  },
);

export const publicMetadataPluginsSchemaProfile: Profile = makeProfile(
  "public-metadata-plugins-schema",
  {
    openApi: {},
    username: {},
    twoFactor: {
      issuer: "Public Metadata Test",
    },
    organization: {},
    jwt: {},
    apiKey: {},
  },
);

export const publicMetadataDisabledProfile: Profile = makeProfile(
  "public-metadata-disabled",
  {},
);
