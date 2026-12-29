import type { auth } from "@bloody-auth/declarations";
import { createAuthClient } from "better-auth/client";
import {
  customSessionClient,
  inferAdditionalFields,
  inferOrgAdditionalFields,
  InferServerPlugin,
  organizationClient,
} from "better-auth/client/plugins";

// 1. Session + additionalFields + customSession client inference
const sessionClient = createAuthClient({
  plugins: [
    inferAdditionalFields<typeof auth>(),
    customSessionClient<typeof auth>(),
  ],
});

const session: typeof sessionClient.$Infer.Session =
  {} as typeof sessionClient.$Infer.Session;

const code: string = session.user.teamCode;
// @ts-expect-error private storage field
session.user.billingSecret;

const region: string = session.session.tenantRegion;
// @ts-expect-error private session storage field
session.session.sessionSecret;

const teamLabel: string = session.teamLabel;
// @ts-expect-error private derived field must not exist on custom session
session.leakedBillingSecret;

// signUp.email input inference (public input field accepted, private non-input rejected)
type SignUpEmailInput = Parameters<typeof sessionClient.signUp.email>[0];
const validSignUpInput: SignUpEmailInput = {
  email: "consumer@example.test",
  name: "Consumer",
  password: "synthetic-password-1234",
  teamCode: "alpha",
};
const invalidSignUpInput: SignUpEmailInput = {
  email: "consumer@example.test",
  name: "Consumer",
  password: "synthetic-password-1234",
  teamCode: "alpha",
  // @ts-expect-error private non-input storage field must not be accepted on signUp.email
  billingSecret: "secret",
};

// 2. Organization extended fields (organization, member, team) + roles
const orgClient = createAuthClient({
  $InferAuth: {} as typeof auth.options,
  plugins: [
    inferAdditionalFields<typeof auth>(),
    organizationClient({
      schema: inferOrgAdditionalFields<typeof auth>(),
      teams: { enabled: true },
      dynamicAccessControl: { enabled: true },
    }),
  ],
});

const clientOrg: typeof orgClient.$Infer.Organization =
  {} as typeof orgClient.$Infer.Organization;
const clientOrgCode: string = clientOrg.orgCode;
// @ts-expect-error private organization storage field
clientOrg.orgPrivateKey;

const clientActiveOrg: typeof orgClient.$Infer.ActiveOrganization =
  {} as typeof orgClient.$Infer.ActiveOrganization;
const activeOrgCode: string = clientActiveOrg.orgCode;
// @ts-expect-error private organization storage field on ActiveOrganization
clientActiveOrg.orgPrivateKey;

const clientMember: typeof orgClient.$Infer.Member =
  {} as typeof orgClient.$Infer.Member;
const clientSeatLabel: string | null | undefined = clientMember.seatLabel;
// @ts-expect-error private member storage field
clientMember.memberInternalNote;

const clientTeam: typeof orgClient.$Infer.Team =
  {} as typeof orgClient.$Infer.Team;
const clientCostCenter: string | null | undefined = clientTeam.costCenter;
// @ts-expect-error private team storage field
clientTeam.teamSecretNote;
// @ts-expect-error built-in hidden team field
clientTeam.memberCount;

const clientInvitation: typeof orgClient.$Infer.Invitation =
  {} as typeof orgClient.$Infer.Invitation;
const clientInviteTag: string | null | undefined = clientInvitation.inviteTag;
// @ts-expect-error private invitation storage field
clientInvitation.inviteAuditSecret;

// 3. Direct typeof auth.$Infer checks (server-inferred public surface)
const serverSession: typeof auth.$Infer.Session =
  {} as typeof auth.$Infer.Session;
const serverTeamCode: string = serverSession.user.teamCode;
const serverTenantRegion: string = serverSession.session.tenantRegion;
const serverTeamLabel: string = serverSession.teamLabel;
// @ts-expect-error private user field omitted from $Infer.Session
serverSession.user.billingSecret;
// @ts-expect-error private session field omitted from $Infer.Session
serverSession.session.sessionSecret;
// @ts-expect-error private derived field must not exist on $Infer.Session
serverSession.leakedBillingSecret;

const serverOrg: typeof auth.$Infer.Organization =
  {} as typeof auth.$Infer.Organization;
const serverOrgCode: string = serverOrg.orgCode;
// @ts-expect-error private organization field omitted from $Infer.Organization
serverOrg.orgPrivateKey;

const serverMember: typeof auth.$Infer.Member =
  {} as typeof auth.$Infer.Member;
const validCustomRole: typeof serverMember.role = "billingAdmin";
const validOwnerRole: typeof serverMember.role = "owner";
// @ts-expect-error invalid organization role
const invalidRole: typeof serverMember.role = "superadmin";
// @ts-expect-error private member field omitted from $Infer.Member
serverMember.memberInternalNote;

const serverTeam: typeof auth.$Infer.Team = {} as typeof auth.$Infer.Team;
const serverCostCenter: string | null | undefined = serverTeam.costCenter;
// @ts-expect-error private team field omitted from $Infer.Team
serverTeam.teamSecretNote;

const serverInvitation: typeof auth.$Infer.Invitation =
  {} as typeof auth.$Infer.Invitation;
const serverInviteTag: string | null | undefined = serverInvitation.inviteTag;
// @ts-expect-error private invitation field omitted from $Infer.Invitation
serverInvitation.inviteAuditSecret;

// 4. Enabled plugin endpoints, $ERROR_CODES, and server-only / disabled omissions
const pluginClient = createAuthClient({
  $InferAuth: {} as typeof auth.options,
  plugins: [
    inferAdditionalFields<typeof auth>(),
    InferServerPlugin<typeof auth, "organization">(),
    InferServerPlugin<typeof auth, "username">(),
  ],
});

const signInUsernameFn = pluginClient.signIn.username;
const usernameAvailableFn = pluginClient.isUsernameAvailable;
const createOrgFn = pluginClient.organization.create;
const createTeamFn = pluginClient.organization.createTeam;
const createRoleFn = pluginClient.organization.createRole;
const orgErrorCode: string = pluginClient.$ERROR_CODES.ORGANIZATION_NOT_FOUND.code;
type BaseErrorCode =
  (typeof auth.$ERROR_CODES)["INVALID_EMAIL_OR_PASSWORD"]["code"];
const baseErrorCode: BaseErrorCode = "INVALID_EMAIL_OR_PASSWORD";

// signIn.username returns AuthUser (with public additionalFields, without disabled plugin fields)
// and organization.listMembers returns { members: Member[]; total: number }
async function verifyClientEndpointCalls() {
  const signInRes = await pluginClient.signIn.username({
    username: "alice",
    password: "synthetic-password-1234",
  });
  if (signInRes.data) {
    const signInUsernameTeamCode: string = signInRes.data.user.teamCode;
    // @ts-expect-error private user field omitted from signIn.username user
    void signInRes.data.user.billingSecret;
    // @ts-expect-error disabled anonymous plugin field must not appear on signIn.username user
    void signInRes.data.user.isAnonymous;
    void signInUsernameTeamCode;
  }

  const membersRes = await pluginClient.organization.listMembers();
  if (membersRes.data) {
    const firstMember = membersRes.data.members[0];
    const listedMemberSeat: string | null | undefined = firstMember?.seatLabel;
    const listedMembersTotal: number = membersRes.data.total;
    void listedMemberSeat;
    void listedMembersTotal;
  }
}

// organizationRole additionalFields input inference on organization.createRole
type CreateRoleInput = Parameters<typeof pluginClient.organization.createRole>[0];
const validCreateRoleInput: CreateRoleInput = {
  role: "auditor",
  permission: { organization: ["update"] },
  additionalFields: {
    roleTag: "finance",
  },
};
const invalidCreateRoleInput: CreateRoleInput = {
  role: "auditor",
  permission: { organization: ["update"] },
  additionalFields: {
    roleTag: "finance",
    // @ts-expect-error private non-input organizationRole field must not be accepted
    roleAuditSecret: "hidden",
  },
};

// @ts-expect-error server-only core setPassword endpoint must not be exposed to client
pluginClient.setPassword;
// @ts-expect-error server-only organization addMember endpoint must not be exposed to client
pluginClient.organization.addMember;
// @ts-expect-error disabled two-factor plugin must not be exposed
pluginClient.twoFactor;
// @ts-expect-error disabled passkey plugin must not be exposed
pluginClient.passkey;

export {
  activeOrgCode,
  baseErrorCode,
  clientCostCenter,
  clientInviteTag,
  clientOrgCode,
  clientSeatLabel,
  code,
  createOrgFn,
  createRoleFn,
  createTeamFn,
  invalidCreateRoleInput,
  invalidRole,
  invalidSignUpInput,
  orgErrorCode,
  region,
  serverCostCenter,
  serverInviteTag,
  serverOrgCode,
  serverTeamCode,
  serverTeamLabel,
  serverTenantRegion,
  signInUsernameFn,
  teamLabel,
  usernameAvailableFn,
  validCreateRoleInput,
  validCustomRole,
  validOwnerRole,
  validSignUpInput,
  verifyClientEndpointCalls,
};
