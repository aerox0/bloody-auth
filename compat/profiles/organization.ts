import { randomBytes } from "node:crypto";
import type {
  Profile,
  ProfileDeliveryConfig,
  ProfileOptions,
  ProfileOrganizationConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";
import { twoFactorProfile } from "./two_factor.js";

export const ORGANIZATION_TEMPLATE = "email.organization_invitation";
export const ORGANIZATION_EFFECT = "organization.invitation";
export const ORGANIZATION_BEFORE_ACCEPT_HOOK =
  "organization.beforeAcceptInvitation";
export const ORGANIZATION_AFTER_ACCEPT_HOOK =
  "organization.afterAcceptInvitation";
export const ORGANIZATION_TWO_FACTOR_TEMPLATE = "email.two_factor_otp";
export const ORGANIZATION_TWO_FACTOR_EFFECT = "twoFactor.sendOTP";
export const ORGANIZATION_VETO_INVITEE_EMAIL =
  "veto-invitee@example.test";
export const ORGANIZATION_BEFORE_ACCEPT_HOOK_1 =
  "organization.beforeAcceptInvitation.1";
export const ORGANIZATION_BEFORE_ACCEPT_HOOK_2 =
  "organization.beforeAcceptInvitation.2";
export const ORGANIZATION_AFTER_ACCEPT_HOOK_1 =
  "organization.afterAcceptInvitation.1";
export const ORGANIZATION_AFTER_ACCEPT_HOOK_2 =
  "organization.afterAcceptInvitation.2";

export const ORGANIZATION_ENV = {
  emailUrl: "BLOOD_TEST_ORGANIZATION_EMAIL_URL",
  emailToken: "BLOOD_TEST_ORGANIZATION_EMAIL_TOKEN",
  trustRoots: "BLOOD_TEST_ORGANIZATION_CA_FILE",
} as const;

type OrganizationEnvNames = {
  emailUrl: string;
  emailToken: string;
  trustRoots: string;
};

export function organizationDeliveryConfig(
  env: OrganizationEnvNames,
  includeTwoFactor = false,
): ProfileDeliveryConfig {
  const templates: ProfileDeliveryConfig["templates"] = [
    {
      name: ORGANIZATION_TEMPLATE,
      channel: "email",
      body: "Invitation to {{organizationName}} for {{email}} as {{role}} ({{invitationId}}) {{link}}",
      link: "{{link}}",
    },
  ];
  if (includeTwoFactor) {
    templates.push({
      name: ORGANIZATION_TWO_FACTOR_TEMPLATE,
      channel: "email",
      body: "Two-factor code for {{name}}: {{otp}}",
      link: "https://example.test/two-factor?code={{url:otp}}",
    });
  }
  return {
    allowPrivateIps: true,
    trustRootsEnv: env.trustRoots,
    email: {
      urlEnv: env.emailUrl,
      tokenEnv: env.emailToken,
      timeoutMs: 2000,
      maxResponseBytes: 4096,
    },
    templates,
  };
}

function baseOptions(): Record<string, unknown> {
  const base = defaultProfile.options as Record<string, unknown>;
  return {
    ...base,
    trustedOrigins: ["https://trusted.example.test"],
    rateLimit: {
      enabled: false,
      storage: "memory",
      window: 10,
      max: 100,
    },
    emailAndPassword: {
      enabled: true,
      autoSignIn: false,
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
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
  };
}

function defaultOrganization(): ProfileOrganizationConfig {
  return {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    hooks: [
      {
        hook: "organization.beforeAcceptInvitation",
        name: ORGANIZATION_BEFORE_ACCEPT_HOOK,
      },
      {
        hook: "organization.afterAcceptInvitation",
        name: ORGANIZATION_AFTER_ACCEPT_HOOK,
      },
    ],
  };
}

type OrganizationProfileInput = {
  id: string;
  organization?: ProfileOrganizationConfig;
  env?: OrganizationEnvNames;
  delivery?: ProfileDeliveryConfig;
  options?: Record<string, unknown>;
  base?: Profile;
  twoFactor?: Profile["twoFactor"];
};

export function organizationProfileFor(input: OrganizationProfileInput): Profile {
  const base = input.base ?? defaultProfile;
  const baseRecord = base.options as Record<string, unknown>;
  const baseAdvanced =
    typeof baseRecord.advanced === "object" && baseRecord.advanced !== null
      ? (baseRecord.advanced as Record<string, unknown>)
      : {};
  const defaults = baseOptions();
  const baseSession =
    typeof baseRecord.session === "object" && baseRecord.session !== null
      ? (baseRecord.session as Record<string, unknown>)
      : {};
  const defaultSession = defaults.session as Record<string, unknown>;
  const options = {
    ...defaults,
    ...baseRecord,
    ...(input.options ?? {}),
    emailAndPassword: defaults.emailAndPassword,
    session: {
      ...baseSession,
      cookieCache: defaultSession.cookieCache,
    },
    rateLimit: defaults.rateLimit,
    trustedOrigins: defaults.trustedOrigins,
    logger: baseRecord.logger ?? defaults.logger,
    telemetry: baseRecord.telemetry ?? defaults.telemetry,
    advanced: {
      ...baseAdvanced,
      disableOriginCheck: true,
      disableCSRFCheck: false,
    },
  };
  return {
    ...base,
    id: input.id,
    keys: { secret: randomBytes(32).toString("base64url") },
    options: options as ProfileOptions,
    ...(input.delivery !== undefined
      ? { delivery: input.delivery }
      : input.env !== undefined
        ? { delivery: organizationDeliveryConfig(input.env) }
        : {}),
    ...(input.organization !== undefined
      ? { organization: input.organization }
      : {}),
    ...(input.twoFactor !== undefined ? { twoFactor: input.twoFactor } : {}),
    fixture: () => {
      const suffix = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Organization User ${suffix}`,
          email: `organization-${suffix}@example.test`,
          password: `synthetic-pass-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const organizationProfile: Profile = organizationProfileFor({
  id: "organization",
  env: ORGANIZATION_ENV,
  organization: defaultOrganization(),
});

export const organizationDisabledProfile: Profile = organizationProfileFor({
  id: "organization-disabled",
});

export const organizationVetoProfile: Profile = organizationProfileFor({
  id: "organization-veto",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    hooks: [
      {
        hook: "organization.beforeAcceptInvitation",
        name: ORGANIZATION_BEFORE_ACCEPT_HOOK,
        vetoValue: ORGANIZATION_VETO_INVITEE_EMAIL,
      },
      {
        hook: "organization.afterAcceptInvitation",
        name: ORGANIZATION_AFTER_ACCEPT_HOOK,
      },
    ],
  },
});

export const organizationLimitsProfile: Profile = organizationProfileFor({
  id: "organization-limits",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    membershipLimit: 2,
    invitationLimit: 1,
    organizationLimit: 1,
  },
});

export const organizationCustomRolesProfile: Profile = organizationProfileFor({
  id: "organization-custom-roles",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    statements: {
      organization: ["update", "delete"],
      member: ["create", "update", "delete"],
      invitation: ["create", "cancel"],
      team: ["create", "update", "delete"],
      ac: ["create", "read", "update", "delete"],
      project: ["create", "read", "update", "delete"],
    },
    roles: {
      owner: {
        organization: ["update", "delete"],
        member: ["create", "update", "delete"],
        invitation: ["create", "cancel"],
        team: ["create", "update", "delete"],
        ac: ["create", "read", "update", "delete"],
        project: ["create", "read", "update", "delete"],
      },
      admin: {
        organization: ["update"],
        member: ["create", "update", "delete"],
        invitation: ["create", "cancel"],
        team: ["create", "update", "delete"],
        ac: ["create", "read", "update", "delete"],
        project: ["create", "read"],
      },
      member: {
        organization: [],
        member: [],
        invitation: [],
        team: [],
        ac: ["read"],
        project: ["read"],
      },
    },
  },
});

export const organizationMappedProfile: Profile = (() => {
  const base = mappingProfile("uuid", "renamed");
  return organizationProfileFor({
    id: "organization-mapped",
    base,
    env: ORGANIZATION_ENV,
    organization: {
      invitationEmail: {
        template: ORGANIZATION_TEMPLATE,
        effect: ORGANIZATION_EFFECT,
      },
      hooks: [
        {
          hook: "organization.beforeAcceptInvitation",
          name: ORGANIZATION_BEFORE_ACCEPT_HOOK,
        },
        {
          hook: "organization.afterAcceptInvitation",
          name: ORGANIZATION_AFTER_ACCEPT_HOOK,
        },
      ],
      schema: {
        organization: {
          modelName: "app_organization",
          fields: {
            name: "org_name",
            slug: "org_slug",
            logo: "org_logo",
            createdAt: "org_created_at",
            metadata: "org_metadata",
          },
          additionalFields: {
            tier: {
              type: "string",
              required: false,
              input: true,
              returned: true,
              fieldName: "org_tier",
            },
          },
        },
        member: {
          modelName: "app_member",
          fields: {
            organizationId: "member_org_id",
            userId: "member_user_id",
            role: "member_role",
            createdAt: "member_created_at",
          },
          additionalFields: {
            note: {
              type: "string",
              required: false,
              input: true,
              returned: true,
              fieldName: "member_note",
            },
          },
        },
        invitation: {
          modelName: "app_invitation",
          fields: {
            organizationId: "invite_org_id",
            email: "invite_email",
            role: "invite_role",
            status: "invite_status",
            expiresAt: "invite_expires_at",
            createdAt: "invite_created_at",
            inviterId: "invite_inviter_id",
          },
          additionalFields: {
            source: {
              type: "string",
              required: false,
              input: true,
              returned: true,
              fieldName: "invite_source",
            },
          },
        },
        session: {
          fields: {
            activeOrganizationId: "active_org_id",
          },
        },
      },
    },
  });
})();

export const organizationTwoFactorProfile: Profile = organizationProfileFor({
  id: "organization-two-factor",
  env: ORGANIZATION_ENV,
  delivery: organizationDeliveryConfig(ORGANIZATION_ENV, true),
  organization: defaultOrganization(),
  twoFactor: twoFactorProfile.twoFactor,
});

export const organizationUuidProfile: Profile = organizationProfileFor({
  id: "organization-uuid",
  base: mappingProfile("uuid", "default"),
  env: ORGANIZATION_ENV,
  organization: defaultOrganization(),
});

export const organizationSerialProfile: Profile = organizationProfileFor({
  id: "organization-serial",
  base: mappingProfile("serial", "default"),
  env: ORGANIZATION_ENV,
  organization: defaultOrganization(),
});

export const organizationConfiguredProfile: Profile = organizationProfileFor({
  id: "organization-configured",
  base: mappingProfile("configured", "default"),
  env: ORGANIZATION_ENV,
  organization: defaultOrganization(),
});

export const organizationMultiHookProfile: Profile = organizationProfileFor({
  id: "organization-multi-hook",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    hooks: [
      {
        hook: "organization.beforeAcceptInvitation",
        name: ORGANIZATION_BEFORE_ACCEPT_HOOK_1,
      },
      {
        hook: "organization.beforeAcceptInvitation",
        name: ORGANIZATION_BEFORE_ACCEPT_HOOK_2,
      },
      {
        hook: "organization.afterAcceptInvitation",
        name: ORGANIZATION_AFTER_ACCEPT_HOOK_1,
      },
      {
        hook: "organization.afterAcceptInvitation",
        name: ORGANIZATION_AFTER_ACCEPT_HOOK_2,
      },
    ],
  },
});

export const organizationMultiHookVetoProfile: Profile = organizationProfileFor({
  id: "organization-multi-hook-veto",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    hooks: [
      {
        hook: "organization.beforeAcceptInvitation",
        name: ORGANIZATION_BEFORE_ACCEPT_HOOK_1,
      },
      {
        hook: "organization.beforeAcceptInvitation",
        name: ORGANIZATION_BEFORE_ACCEPT_HOOK_2,
        vetoValue: ORGANIZATION_VETO_INVITEE_EMAIL,
      },
      {
        hook: "organization.afterAcceptInvitation",
        name: ORGANIZATION_AFTER_ACCEPT_HOOK_1,
      },
    ],
  },
});

export const organizationMutationHooksProfile: Profile = organizationProfileFor({
  id: "organization-mutation-hooks",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    teams: { enabled: true },
    hooks: [
      {
        hook: "organization.beforeCreateOrganization",
        name: "organization.beforeCreateOrganization",
        data: {
          name: "Hooked Org",
          slug: "hooked-org",
          metadata: { hooked: true },
        },
      },
      {
        hook: "organization.beforeAddMember",
        name: "organization.beforeAddMember",
        data: { role: "admin" },
      },
      {
        hook: "organization.beforeCreateTeam",
        name: "organization.beforeCreateTeam",
        data: { name: "Hooked Team", id: "hooked-team-id" },
      },
      {
        hook: "organization.beforeUpdateOrganization",
        name: "organization.beforeUpdateOrganization",
        data: { name: "Hook Updated Org", metadata: { updated: true } },
      },
      {
        hook: "organization.beforeUpdateMemberRole",
        name: "organization.beforeUpdateMemberRole",
        data: { role: "member" },
      },
      {
        hook: "organization.beforeCreateInvitation",
        name: "organization.beforeCreateInvitation",
        data: {
          id: "hooked-invitation-id",
          role: "admin",
          email: "hooked-invitee@example.test",
          teamIds: ["hooked-team-id"],
          teamId: "ignored-hook-team",
        },
      },
      {
        hook: "organization.beforeUpdateTeam",
        name: "organization.beforeUpdateTeam",
        data: { name: "Hooked Updated Team" },
      },
      {
        hook: "organization.afterDeleteOrganization",
        name: "organization.afterDeleteOrganization",
      },
    ],
  },
});

export const organizationMutationHooksNoTeamsProfile: Profile = organizationProfileFor({
  id: "organization-mutation-hooks-no-teams",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    hooks: [
      {
        hook: "organization.beforeCreateInvitation",
        name: "organization.beforeCreateInvitation",
        data: {
          id: "hooked-invitation-no-teams",
          role: "admin",
          email: "hooked-no-teams@example.test",
          teamIds: ["ghost-team"],
          teamId: "ghost-team",
        },
      },
    ],
  },
});

export const organizationOptionsProfile: Profile = organizationProfileFor({
  id: "organization-options",
  env: ORGANIZATION_ENV,
  organization: {
    invitationEmail: {
      template: ORGANIZATION_TEMPLATE,
      effect: ORGANIZATION_EFFECT,
    },
    creatorRole: "admin",
    cancelPendingInvitationsOnReInvite: true,
    disableOrganizationDeletion: true,
  },
});

export const organizationNoCreateProfile: Profile = organizationProfileFor({
  id: "organization-no-create",
  env: ORGANIZATION_ENV,
  organization: {
    allowUserToCreateOrganization: false,
  },
});
