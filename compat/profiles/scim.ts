import { randomBytes } from "node:crypto";
import type { Profile, ProfileOptions, ProfileScimConfig } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

function baseOptions(): Record<string, unknown> {
  const base = defaultProfile.options as Record<string, unknown>;
  return {
    ...base,
    trustedOrigins: ["{origin}", "https://trusted.example.test"],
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
    session: { cookieCache: { enabled: false } },
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
    logger: { disabled: true },
    telemetry: { enabled: false },
  };
}

function scimProfileFor(input: {
  id: string;
  scim?: ProfileScimConfig;
  options?: Record<string, unknown>;
  organization?: boolean;
}): Profile {
  const base = defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const defaults = baseOptions();
  const inputOptions = input.options ?? {};
  const inputAdvanced =
    typeof inputOptions.advanced === "object" && inputOptions.advanced !== null
      ? (inputOptions.advanced as Record<string, unknown>)
      : {};
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
      : {};
  const options = {
    ...defaults,
    ...baseRecord,
    ...inputOptions,
    emailAndPassword: {
      ...(defaults.emailAndPassword as Record<string, unknown>),
      ...((inputOptions.emailAndPassword as Record<string, unknown>) ?? {}),
    },
    session: {
      ...(defaults.session as Record<string, unknown>),
      ...((inputOptions.session as Record<string, unknown>) ?? {}),
    },
    rateLimit: inputOptions.rateLimit ?? defaults.rateLimit,
    trustedOrigins: inputOptions.trustedOrigins ?? defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      ...(defaults.advanced as Record<string, unknown>),
      ...inputAdvanced,
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.organization ? { organization: {} } : {}),
    ...(input.scim !== undefined ? { scim: input.scim } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `SCIM User ${suffix}`,
          email: `scim-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

const MANAGED_SECRET = "scim-managed-test-secret-at-least-32-characters";

export const scimProfile: Profile = scimProfileFor({
  id: "scim",
  organization: true,
  scim: {
    managedConnections: {
      credentialHashSecret: MANAGED_SECRET,
    },
    organizationProjection: {
      enabled: true,
      membershipSource: "groups",
      defaultRole: "member",
      roleMappings: [
        { groupExternalId: "finance-admins", roles: ["admin"] },
      ],
    },
  },
});

export const scimDisabledProfile: Profile = scimProfileFor({
  id: "scim-disabled",
});

export const scimStaticProfile: Profile = scimProfileFor({
  id: "scim-static",
  scim: {
    connections: [
      {
        id: "workforce",
        credentials: [
          {
            id: "workforce-token",
            token: "workforce-scim-token",
          },
        ],
      },
      {
        id: "contractors",
        provisioningDomainId: "workspace-contractors",
        credentials: [
          {
            id: "contractor-token",
            token: "contractor-scim-token",
            scopes: ["scim.users.read", "scim.users.write"],
          },
        ],
      },
    ],
  },
});

export const scimManagedProfile: Profile = scimProfileFor({
  id: "scim-managed",
  scim: {
    managedConnections: {
      credentialHashSecret: MANAGED_SECRET,
      maxActiveCredentials: 2,
      lastUsedWriteIntervalSeconds: 0,
    },
  },
});

export const scimMappedProfile: Profile = scimProfileFor({
  id: "scim-mapped",
  options: {
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
      database: { generateId: "uuid" },
    },
  },
  scim: {
    managedConnections: { credentialHashSecret: MANAGED_SECRET },
    schema: {
      scimUser: {
        modelName: "app_scim_user",
        fields: {
          connectionId: "scim_connection_id",
          userId: "scim_auth_user_id",
          userName: "scim_user_name",
          active: "scim_is_active",
        },
      },
      scimGroup: {
        modelName: "app_scim_group",
        fields: {
          connectionId: "scim_connection_id",
          displayName: "scim_group_name",
        },
      },
      scimGroupMember: {
        modelName: "app_scim_group_member",
        fields: {
          connectionId: "scim_connection_id",
          groupId: "scim_group_id",
          scimUserId: "scim_user_id",
        },
      },
      scimManagedConnection: {
        modelName: "app_scim_managed_connection",
        fields: { connectionId: "scim_connection_identifier" },
      },
      scimManagedCredential: {
        modelName: "app_scim_managed_credential",
        fields: { credentialId: "scim_credential_identifier" },
      },
      scimManagedConnectionEvent: {
        modelName: "app_scim_managed_event",
        fields: { connectionRecordId: "scim_connection_record_id" },
      },
    },
  },
});

export const scimSerialProfile: Profile = scimProfileFor({
  id: "scim-serial",
  options: {
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
      database: { generateId: "serial" },
    },
  },
  scim: {
    managedConnections: { credentialHashSecret: MANAGED_SECRET },
  },
});

export const scimConfiguredProfile: Profile = scimProfileFor({
  id: "scim-configured",
  options: {
    advanced: {
      disableOriginCheck: true,
      disableCSRFCheck: false,
      database: {
        generateId: { fixture: "deterministic", prefix: "scim_", start: 1 },
      },
    },
  },
  scim: {
    managedConnections: { credentialHashSecret: MANAGED_SECRET },
  },
});

export const scimDynamicProfile: Profile = scimProfileFor({
  id: "scim-dynamic",
  scim: {
    connections: [
      { id: "workforce", credentials: [] },
      {
        id: "contractors",
        provisioningDomainId: "workspace-contractors",
        credentials: [],
      },
    ],
    dynamicCredentials: [
      {
        token: "dynamic-declared-token",
        kind: "declared",
        connectionId: "workforce",
        credentialId: "dynamic-declared",
        scopes: [
          "scim.users.read",
          "scim.users.write",
          "scim.groups.read",
          "scim.groups.write",
        ],
      },
      {
        token: "dynamic-readonly-token",
        kind: "declared",
        connectionId: "workforce",
        credentialId: "dynamic-readonly",
        scopes: ["scim.users.read"],
      },
      {
        token: "dynamic-resolved-token",
        kind: "resolved",
        credentialId: "dynamic-resolved",
        connection: {
          id: "resolved-connection",
          provisioningDomainId: "workspace-resolved",
        },
        scopes: [
          "scim.users.read",
          "scim.users.write",
          "scim.groups.read",
          "scim.groups.write",
        ],
      },
      {
        token: "dynamic-expired-token",
        kind: "declared",
        connectionId: "workforce",
        scopes: ["scim.users.read"],
        expiresInSeconds: -10,
      },
      { token: "dynamic-invalid-token", kind: "invalid" },
      { token: "dynamic-null-token", kind: "null" },
      { token: "dynamic-ambiguous-token", kind: "ambiguous" },
      { token: "dynamic-throw-token", kind: "throw" },
    ],
  },
});

export const scimIdentityProfile: Profile = scimProfileFor({
  id: "scim-identity",
  organization: true,
  scim: {
    connections: [
      {
        id: "workforce",
        credentials: [
          { id: "workforce-token", token: "workforce-scim-token" },
        ],
      },
    ],
    identity: {
      resolveMode: "link_by_email",
      linkProfile: "preserve",
      linkEmails: ["ada@example.com"],
    },
    organizationProjection: {
      enabled: true,
      membershipSource: "groups",
      defaultRole: "member",
    },
  },
});

export const scimRejectIdentityProfile: Profile = scimProfileFor({
  id: "scim-reject-identity",
  scim: {
    connections: [
      {
        id: "workforce",
        credentials: [
          { id: "workforce-token", token: "workforce-scim-token" },
        ],
      },
    ],
    identity: {
      resolveMode: "reject",
      rejectCode: "SCIM_IDENTITY_REJECTED",
      rejectMessage: "Directory identity is not allowed",
    },
  },
});

export const scimEntraProfile: Profile = scimProfileFor({
  id: "scim-entra",
  scim: {
    connections: [
      {
        id: "entra",
        credentials: [{ id: "entra-token", token: "entra-scim-token" }],
      },
    ],
    compatibility: {
      microsoftEntra: { acceptLegacyGroupSchema: true },
    },
  },
});

export const scimSsoProfile: Profile = {
  ...scimProfileFor({
    id: "scim-sso",
    organization: true,
    options: {
      trustedOrigins: [
        "{origin}",
        "{ssoIdpOrigin}",
        "https://trusted.example.test",
      ],
    },
    scim: {
      connections: [
        {
          id: "workforce",
          credentials: [
            { id: "workforce-token", token: "workforce-scim-token" },
          ],
        },
      ],
      managedConnections: { credentialHashSecret: MANAGED_SECRET },
      organizationProjection: {
        enabled: true,
        membershipSource: "groups",
        defaultRole: "member",
      },
    },
  }),
  oauth: { allowPrivateIps: true, trustRootsEnv: "BLOOD_TEST_SSO_CA_FILE" },
  sso: {
    domainVerification: { enabled: true },
    providersLimit: 10,
    dnsResolver: "{dns}",
    resolveUser: {
      mode: "scim_active_link",
      scimConnectionId: "workforce",
      rejectCode: "SCIM_USER_NOT_ACTIVE",
      rejectMessage: "This directory user is not active",
    },
  },
};
