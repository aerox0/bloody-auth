import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

function coreOptionProfile(
  id: string,
  extraOptions: Record<string, unknown>,
  extraProfile: Partial<Profile> = {},
): Profile {
  return {
    ...defaultProfile,
    ...extraProfile,
    id,
    schema: "public",
    options: {
      ...defaultProfile.options,
      ...extraOptions,
    },
  };
}

export const ipDisabledProfile: Profile = coreOptionProfile(
  "core-opt-ip-disabled",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      ipAddress: {
        disableIpTracking: true,
      },
    },
  },
);

export const ipHeadersIpv6Profile: Profile = coreOptionProfile(
  "core-opt-ip-headers-ipv6",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      ipAddress: {
        ipAddressHeaders: ["x-real-ip"],
        ipv6Subnet: 64,
      },
    },
  },
);

export const disabledPathsProfile: Profile = coreOptionProfile(
  "core-opt-disabled-paths",
  {
    disabledPaths: ["/ok"],
  },
  {
    openApi: {},
  },
);

export const skipTrailingSlashesProfile: Profile = coreOptionProfile(
  "core-opt-skip-trailing-slashes",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      skipTrailingSlashes: true,
    },
  },
);

export const appNameProfile: Profile = coreOptionProfile(
  "core-opt-app-name",
  {
    appName: "Bloody Custom App",
  },
  {
    twoFactor: {
      skipVerificationOnEnable: false,
    },
  },
);

export const defaultFindManyLimitProfile: Profile = coreOptionProfile(
  "core-opt-default-find-many-limit",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      database: {
        generateId: "text",
        defaultFindManyLimit: 2,
      },
    },
  },
);

export const databaseJoinsProfile: Profile = coreOptionProfile(
  "core-opt-database-joins",
  {
    session: {
      expiresIn: 60 * 60 * 24 * 7,
      updateAge: 60 * 60 * 24,
      cookieCache: {
        enabled: true,
        maxAge: 300,
        strategy: "compact",
      },
    },
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      database: {
        generateId: "text",
        joins: true,
      },
    },
  },
  {
    organization: { allowUserToCreateOrganization: true },
    admin: {},
    twoFactor: { skipVerificationOnEnable: false },
  },
);

export const crossSubDomainAdditionalProfile: Profile = coreOptionProfile(
  "core-opt-cross-subdomain-additional",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      crossSubDomainCookies: {
        enabled: true,
        domain: "example.test",
        additionalCookies: ["custom_shared_cookie"],
      },
    },
  },
);

export const databaseCasingCamelProfile: Profile = coreOptionProfile(
  "core-opt-db-casing-camel",
  {},
  {
    databaseCasing: "camel",
  },
);

export const databaseCasingSnakeProfile: Profile = coreOptionProfile(
  "core-opt-db-casing-snake",
  {},
  {
    databaseCasing: "snake",
  },
);

export const dynamicBaseUrlAutoProfile: Profile = coreOptionProfile(
  "core-opt-baseurl-auto",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      trustedProxyHeaders: true,
    },
  },
  {
    dynamicBaseURL: {
      allowedHosts: ["127.0.0.1:*", "tenant-*.example.test"],
      fallback: "http://fallback.example.test",
      protocol: "auto",
    },
  },
);

export const dynamicBaseUrlHttpProfile: Profile = coreOptionProfile(
  "core-opt-baseurl-http",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      trustedProxyHeaders: true,
    },
  },
  {
    dynamicBaseURL: {
      allowedHosts: ["127.0.0.1:*", "app.example.test"],
      protocol: "http",
    },
  },
);

export const dynamicBaseUrlHttpsProfile: Profile = coreOptionProfile(
  "core-opt-baseurl-https",
  {
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      trustedProxyHeaders: true,
    },
  },
  {
    dynamicBaseURL: {
      allowedHosts: ["127.0.0.1:*", "secure.example.test"],
      fallback: "https://secure.example.test",
      protocol: "https",
    },
  },
);
