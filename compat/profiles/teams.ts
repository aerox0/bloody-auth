import type { Profile, ProfileOrganizationConfig } from "../harness/profile.js";
import { mappingProfile } from "./mappings.js";
import { organizationProfileFor } from "./organization.js";

export const TEAMS_BEFORE_CREATE_HOOK = "organization.beforeCreateTeam";
export const TEAMS_AFTER_CREATE_HOOK = "organization.afterCreateTeam";
export const TEAMS_BEFORE_UPDATE_HOOK = "organization.beforeUpdateTeam";
export const TEAMS_AFTER_UPDATE_HOOK = "organization.afterUpdateTeam";
export const TEAMS_BEFORE_DELETE_HOOK = "organization.beforeDeleteTeam";
export const TEAMS_AFTER_DELETE_HOOK = "organization.afterDeleteTeam";
export const TEAMS_BEFORE_ADD_MEMBER_HOOK = "organization.beforeAddTeamMember";
export const TEAMS_AFTER_ADD_MEMBER_HOOK = "organization.afterAddTeamMember";
export const TEAMS_BEFORE_REMOVE_MEMBER_HOOK =
  "organization.beforeRemoveTeamMember";
export const TEAMS_AFTER_REMOVE_MEMBER_HOOK =
  "organization.afterRemoveTeamMember";
export const TEAMS_VETO_NAME = "Blocked Team";

const TEAMS_STATEMENTS: Record<string, string[]> = {
  organization: ["update", "delete"],
  member: ["create", "update", "delete"],
  invitation: ["create", "cancel"],
  team: ["create", "update", "delete"],
  ac: ["create", "read", "update", "delete"],
  project: ["create", "read", "update", "delete"],
  sales: ["create", "read", "update", "delete"],
};

const TEAMS_ROLES: Record<string, Record<string, string[]>> = {
  owner: {
    organization: ["update", "delete"],
    member: ["create", "update", "delete"],
    invitation: ["create", "cancel"],
    team: ["create", "update", "delete"],
    ac: ["create", "read", "update", "delete"],
    project: ["create", "read", "update", "delete"],
    sales: ["create", "read", "update", "delete"],
  },
  admin: {
    organization: ["update"],
    member: ["create", "update", "delete"],
    invitation: ["create", "cancel"],
    team: ["create", "update", "delete"],
    ac: ["create", "read", "update", "delete"],
    project: ["create", "read", "update"],
    sales: ["create", "read"],
  },
  member: {
    organization: [],
    member: [],
    invitation: [],
    team: [],
    ac: ["read"],
    project: ["read"],
    sales: ["read"],
  },
};

function teamsOrganization(extra: Partial<ProfileOrganizationConfig> = {}): ProfileOrganizationConfig {
  return {
    statements: TEAMS_STATEMENTS,
    roles: TEAMS_ROLES,
    ...extra,
  };
}

function baseTeamsConfig(extra: Partial<ProfileOrganizationConfig> = {}): ProfileOrganizationConfig {
  return teamsOrganization({
    teams: { enabled: true },
    dynamicAccessControl: { enabled: true },
    ...extra,
  });
}

export const teamsProfile: Profile = organizationProfileFor({
  id: "teams",
  organization: baseTeamsConfig(),
});

export const teamsDisabledProfile: Profile = organizationProfileFor({
  id: "teams-disabled",
  organization: teamsOrganization({
    teams: { enabled: false },
    dynamicAccessControl: { enabled: false },
  }),
});

export const teamsOffProfile: Profile = organizationProfileFor({
  id: "teams-off",
  organization: teamsOrganization({
    teams: { enabled: false },
    dynamicAccessControl: { enabled: true },
  }),
});

export const dynamicOffProfile: Profile = organizationProfileFor({
  id: "teams-dynamic-off",
  organization: {
    teams: { enabled: true },
    dynamicAccessControl: { enabled: false },
  },
});

export const teamsLimitsProfile: Profile = organizationProfileFor({
  id: "teams-limits",
  organization: baseTeamsConfig({
    teams: {
      enabled: true,
      defaultTeam: { enabled: false },
      maximumTeams: 2,
      maximumMembersPerTeam: 1,
      allowRemovingAllTeams: false,
    },
    dynamicAccessControl: { enabled: true, maximumRolesPerOrganization: 1 },
  }),
});

export const teamsHooksProfile: Profile = organizationProfileFor({
  id: "teams-hooks",
  organization: baseTeamsConfig({
    teams: { enabled: true, allowRemovingAllTeams: true },
    hooks: [
      {
        hook: "organization.beforeCreateTeam",
        name: TEAMS_BEFORE_CREATE_HOOK,
      },
      {
        hook: "organization.afterCreateTeam",
        name: TEAMS_AFTER_CREATE_HOOK,
      },
      {
        hook: "organization.beforeUpdateTeam",
        name: TEAMS_BEFORE_UPDATE_HOOK,
      },
      {
        hook: "organization.afterUpdateTeam",
        name: TEAMS_AFTER_UPDATE_HOOK,
      },
      {
        hook: "organization.beforeDeleteTeam",
        name: TEAMS_BEFORE_DELETE_HOOK,
      },
      {
        hook: "organization.afterDeleteTeam",
        name: TEAMS_AFTER_DELETE_HOOK,
      },
      {
        hook: "organization.beforeAddTeamMember",
        name: TEAMS_BEFORE_ADD_MEMBER_HOOK,
      },
      {
        hook: "organization.afterAddTeamMember",
        name: TEAMS_AFTER_ADD_MEMBER_HOOK,
      },
      {
        hook: "organization.beforeRemoveTeamMember",
        name: TEAMS_BEFORE_REMOVE_MEMBER_HOOK,
      },
      {
        hook: "organization.afterRemoveTeamMember",
        name: TEAMS_AFTER_REMOVE_MEMBER_HOOK,
      },
    ],
  }),
});

export const teamsVetoProfile: Profile = organizationProfileFor({
  id: "teams-veto",
  organization: baseTeamsConfig({
    hooks: [
      {
        hook: "organization.beforeCreateTeam",
        name: TEAMS_BEFORE_CREATE_HOOK,
        vetoValue: TEAMS_VETO_NAME,
      },
    ],
  }),
});

function mappedTeamsProfile(): Profile {
  const base = mappingProfile("uuid", "renamed");
  return organizationProfileFor({
    id: "teams-mapped",
    base,
    organization: baseTeamsConfig({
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
            teamId: "invite_team_id",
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
        team: {
          modelName: "app_team",
          fields: {
            name: "team_name",
            memberCount: "team_member_count",
            organizationId: "team_org_id",
            createdAt: "team_created_at",
            updatedAt: "team_updated_at",
          },
          additionalFields: {
            label: {
              type: "string",
              required: false,
              input: true,
              returned: true,
              fieldName: "team_label",
            },
          },
        },
        teamMember: {
          modelName: "app_team_member",
          fields: {
            teamId: "tm_team_id",
            userId: "tm_user_id",
            membershipKey: "tm_membership_key",
            createdAt: "tm_created_at",
          },
        },
        organizationRole: {
          modelName: "app_organization_role",
          fields: {
            organizationId: "role_org_id",
            role: "role_name",
            permission: "role_permission",
            createdAt: "role_created_at",
            updatedAt: "role_updated_at",
          },
          additionalFields: {
            color: {
              type: "string",
              required: false,
              input: true,
              returned: true,
              fieldName: "role_color",
            },
          },
        },
        session: {
          fields: {
            activeOrganizationId: "active_org_id",
            activeTeamId: "active_team_id",
          },
        },
      },
    }),
  });
}

export const teamsMappedProfile: Profile = mappedTeamsProfile();

export const teamsSerialProfile: Profile = organizationProfileFor({
  id: "teams-serial",
  base: mappingProfile("serial", "default"),
  organization: baseTeamsConfig(),
});

export const teamsConfiguredProfile: Profile = organizationProfileFor({
  id: "teams-configured",
  base: mappingProfile("configured", "default"),
  organization: baseTeamsConfig(),
});

export const teamsDefaultProfile: Profile = teamsProfile;
export default teamsProfile;
