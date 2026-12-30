import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "bun:test";
import {
  collectExports,
  collectOptionRows,
  collectSecurityTestRows,
  diffInventory,
  inventory,
} from "../harness/inventory.js";
import type { Inventory } from "../harness/inventory.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const contractPath = resolve(compatRoot, "contracts/1.7.31.json");
const cloneRoot = "../../better-auth";

let cachedInventoryPromise: Promise<Inventory> | null = null;
function getSharedInventory(): Promise<Inventory> {
  if (!cachedInventoryPromise) {
    cachedInventoryPromise = inventory(cloneRoot);
  }
  return cachedInventoryPromise;
}

const adminCoveredOperations = new Set([
  "setRole",
  "getUser",
  "createUser",
  "adminUpdateUser",
  "listUsers",
  "listUserSessions",
  "unbanUser",
  "banUser",
  "impersonateUser",
  "stopImpersonating",
  "revokeUserSession",
  "revokeUserSessions",
  "removeUser",
  "setUserPassword",
  "userHasPermission",
]);

const anonymousCoveredOperations = new Set([
  "deleteAnonymousUser",
  "signInAnonymous",
]);

const usernameCoveredOperations = new Set([
  "isUsernameAvailable",
  "signInUsername",
]);

const emailOtpCoveredOperations = new Set([
  "changeEmailEmailOTP",
  "checkVerificationOTP",
  "createVerificationOTP",
  "forgetPasswordEmailOTP",
  "getVerificationOTP",
  "requestEmailChangeEmailOTP",
  "requestPasswordResetEmailOTP",
  "resetPasswordEmailOTP",
  "sendVerificationOTP",
  "signInEmailOTP",
  "verifyEmailOTP",
]);

const phoneNumberCoveredOperations = new Set([
  "consumePhoneNumberOTP",
  "requestPasswordResetPhoneNumber",
  "resetPasswordPhoneNumber",
  "sendPhoneNumberOTP",
  "signInPhoneNumber",
  "verifyPhoneNumber",
]);

const magicLinkCoveredOperations = new Set([
  "magicLinkVerify",
  "signInMagicLink",
]);

const oneTimeTokenCoveredOperations = new Set([
  "generateOneTimeToken",
  "verifyOneTimeToken",
]);

const apiKeyCoveredOperations = new Set([
  "createApiKey",
  "deleteApiKey",
  "getApiKey",
  "listApiKeys",
  "updateApiKey",
  "deleteAllExpiredApiKeys",
  "verifyApiKey",
]);

const jwtCoveredOperations = new Set([
  "getJwks",
  "getToken",
  "signJWT",
  "verifyJWT",
]);

const passkeyCoveredOperations = new Set([
  "generatePasskeyRegistrationOptions",
  "verifyPasskeyRegistration",
  "generatePasskeyAuthenticationOptions",
  "verifyPasskeyAuthentication",
  "listPasskeys",
  "deletePasskey",
  "updatePasskey",
]);

const siweCoveredOperations = new Set([
  "getSiweNonce",
  "getNonce",
  "verifySiweMessage",
]);

const deviceAuthorizationCoveredOperations = new Set([
  "deviceCode",
  "deviceToken",
  "deviceVerify",
  "deviceApprove",
  "deviceDeny",
]);

const oauthProviderCoveredOperations = new Set([
  "adminCreateOAuthClient",
  "adminUpdateOAuthClient",
  "createOAuthClient",
  "deleteOAuthClient",
  "deleteOAuthConsent",
  "getOAuthClient",
  "getOAuthClientPublic",
  "getOAuthClientPublicPrelogin",
  "getOAuthClients",
  "getOAuthConsent",
  "getOAuthConsents",
  "getOAuthServerConfig",
  "getOpenIdConfig",
  "oauth2Authorize",
  "oauth2Consent",
  "oauth2Continue",
  "registerOAuthClient",
  "rotateClientKeys",
  "rotateClientSecret",
  "updateOAuthClient",
  "updateOAuthConsent",
]);

const oauthTokenCoveredOperations = new Set([
  "oauth2Token",
  "oauth2UserInfo",
  "oauth2Introspect",
  "oauth2Revoke",
  "oauth2EndSession",
  "oauth2EndSessionConfirmation",
]);

const oauthResourceCoveredOperations = new Set([
  "adminCreateOAuthResource",
  "adminListOAuthResources",
  "adminGetOAuthResource",
  "adminUpdateOAuthResource",
  "adminDeleteOAuthResource",
  "adminLinkClientResource",
  "adminUnlinkClientResource",
]);

const multiSessionCoveredOperations = new Set([
  "listDeviceSessions",
  "revokeDeviceSession",
  "setActiveSession",
]);

const customSessionCoveredOperations = new Set(["getSession"]);

const additionalFieldsCoveredOperations = new Set([
  "options.user.additionalFields",
  "options.session.additionalFields",
]);

const ssoCoveredOperations = new Set([
  "registerSSOProvider",
  "listSSOProviders",
  "getSSOProvider",
  "updateSSOProvider",
  "deleteSSOProvider",
  "requestDomainVerification",
  "verifyDomain",
  "signInSSO",
  "callbackSSO",
  "callbackSSOShared",
  "spMetadata",
  "acsEndpoint",
  "sloEndpoint",
  "initiateSLO",
]);

const scimCoveredOperations = new Set([
  "getSCIMServiceProviderConfig",
  "getSCIMSchemas",
  "getSCIMSchema",
  "getSCIMResourceTypes",
  "getSCIMResourceType",
  "createSCIMUser",
  "getSCIMUser",
  "listSCIMUsers",
  "replaceSCIMUser",
  "patchSCIMUser",
  "deleteSCIMUser",
  "createSCIMGroup",
  "getSCIMGroup",
  "listSCIMGroups",
  "replaceSCIMGroup",
  "patchSCIMGroup",
  "deleteSCIMGroup",
  "createSCIMManagedConnection",
  "listSCIMManagedConnections",
  "getSCIMManagedConnection",
  "rotateSCIMManagedCredential",
  "revokeSCIMManagedCredential",
  "decommissionSCIMManagedConnection",
  "listSCIMManagedConnectionEvents",
  "decommissionSCIMConnection",
  "reconcileSCIMProjection",
]);

const expoCoveredOperations = new Set(["expoAuthorizationProxy"]);

const electronCoveredOperations = new Set([
  "electronInitOAuthProxy",
  "electronTransferUser",
  "electronToken",
]);

const stripeCoveredOperations = new Set([
  "stripeWebhook",
  "upgradeSubscription",
  "cancelSubscription",
  "restoreSubscription",
  "listActiveSubscriptions",
  "subscriptionSuccess",
  "createBillingPortal",
]);

const openApiCoveredOperations = new Set([
  "generateOpenAPISchema",
  "openAPIReference",
]);

const organizationCoveredOperations = new Set([
  "acceptInvitation",
  "addTeamMember",
  "createOrgRole",
  "createTeam",
  "deleteOrgRole",
  "getOrgRole",
  "listOrgRoles",
  "listOrganizationTeams",
  "listTeamMembers",
  "listUserTeams",
  "removeTeam",
  "removeTeamMember",
  "setActiveTeam",
  "updateOrgRole",
  "updateTeam",
  "addMember",
  "cancelInvitation",
  "checkOrganizationSlug",
  "createInvitation",
  "createOrganization",
  "deleteOrganization",
  "getActiveMember",
  "getActiveMemberRole",
  "getFullOrganization",
  "getInvitation",
  "getOrganization",
  "hasPermission",
  "leaveOrganization",
  "listInvitations",
  "listMembers",
  "listOrganizations",
  "listUserInvitations",
  "rejectInvitation",
  "removeMember",
  "setActiveOrganization",
  "updateMemberRole",
  "updateOrganization",
]);


describe("versioned contract inventory", () => {
  it("keeps hidden operations", async () => {
    const x = await getSharedInventory();
    const missing = structuredClone(x);
    missing.rows = missing.rows.filter(
      (row) => !(row.feature === "core" && row.operation === "setPassword"),
    );

    expect([x.paths.length, x.http.length, x.social.length, x.presets.length]).toEqual([
      30, 32, 36, 10,
    ]);
    expect(diffInventory(missing, x).join(" ")).toContain("setPassword");
  });

  it("merges duplicate option declarations without splitting union type text", async () => {
    const x = await getSharedInventory();
    const typeOf = (operation: string) =>
      x.rows.find((row) => row.operation === operation)?.schema.type;

    expect(typeOf("options.database.casing")).toBe('"snake" | "camel"');
    expect(typeOf("options.database.debugLogs.count")).toBe(
      "boolean | undefined",
    );
    expect(typeOf("options.database.debugLogs.logCondition")).toBe(
      "(() => boolean) | undefined",
    );
  });

  it("regenerates the saved contract deterministically", async () => {
    const savedText = await readFile(contractPath, "utf8");
    const saved = JSON.parse(savedText) as Inventory;
    const actual = await inventory(cloneRoot);

    expect(diffInventory(saved, actual)).toEqual([]);
    expect(`${JSON.stringify(actual, null, 2)}\n`).toBe(savedText);
    expect(`${JSON.stringify(await inventory(cloneRoot), null, 2)}\n`).toBe(
      savedText,
    );
  });

  it("tracks every server-only operation named by upstream security tests", async () => {
    const x = await getSharedInventory();
    const hidden = x.rows.filter((row) => row.visibility === "server-only");
    const operations = hidden.map((row) => row.operation);

    for (const operation of [
      "setPassword",
      "addMember",
      "viewBackupCodes",
      "generateTOTP",
      "createVerificationOTP",
      "getVerificationOTP",
      "signJWT",
      "verifyJWT",
      "verifyApiKey",
    ]) {
      expect(operations).toContain(operation);
    }
    expect(hidden.every((row) => row.mode === "library")).toBe(true);
  });

  it("records provenance, activation, schema, errors and covered/withheld/uncovered status for every row", async () => {
    const x = await getSharedInventory();
    const keys = new Set<string>();

    expect(x.rows.length).toBeGreaterThan(0);
    for (const row of x.rows) {
      expect(row.source).toMatch(/^packages\//);
      expect(row.activation.length).toBeGreaterThan(0);
      expect(row.schema).toBeTypeOf("object");
      expect(Array.isArray(row.publicErrors)).toBe(true);
      expect(["covered", "withheld", "uncovered"]).toContain(row.status);
      keys.add(
        [row.feature, row.operation, row.visibility, row.method, row.path, row.mode].join(
          "\u0000",
        ),
      );
    }
    expect(keys.size).toBe(x.rows.length);
    const coreOperations = x.rows.filter(
      (row) =>
        row.feature === "core" &&
        (row.mode === "http" || row.mode === "library"),
    );
    expect(coreOperations).toHaveLength(33);
    expect(coreOperations.every((row) => row.status === "covered")).toBe(true);
    const coveredNonCore = x.rows.filter(
      (row) =>
        !(
          row.feature === "core" &&
          (row.mode === "http" || row.mode === "library")
        ) && row.status === "covered",
    );
    expect(coveredNonCore).toHaveLength(461);
    const redirectsPopupCoveredOperations = new Set(["oauthPopupStart"]);
    const redirectsProxyCoveredOperations = new Set([
      "oAuthProxy",
      "oauthProxyCompletion",
    ]);
    const isRedirectsCovered = (row: { feature: string; operation: string; mode: string }) =>
      (row.feature === "oauth-popup" &&
        row.mode === "http" &&
        redirectsPopupCoveredOperations.has(row.operation)) ||
      (row.feature === "oauth-proxy" &&
        row.mode === "http" &&
        redirectsProxyCoveredOperations.has(row.operation));
    const twoFactorCoveredOperations = new Set([
      "disableTwoFactor",
      "enableTwoFactor",
      "generateBackupCodes",
      "generateTOTP",
      "getTOTPURI",
      "send2FaOTP",
      "verifyBackupCode",
      "verifyOTP",
      "verifyTOTP",
      "viewBackupCodes",
    ]);
    expect(
      coveredNonCore.every(
        (row) =>
          row.feature === "social" ||
          (row.feature === "one-tap" && row.operation === "oneTapCallback") ||
          (row.feature === "two-factor" &&
            twoFactorCoveredOperations.has(row.operation)) ||
          (row.feature === "organization" &&
            (row.mode === "http" || row.mode === "library") &&
            organizationCoveredOperations.has(row.operation)) ||
          (row.feature === "generic-oauth" && row.mode === "preset") ||
          (row.feature === "admin" &&
            row.mode === "http" &&
            adminCoveredOperations.has(row.operation)) ||
          (row.feature === "anonymous" &&
            row.mode === "http" &&
            anonymousCoveredOperations.has(row.operation)) ||
          (row.feature === "username" &&
            row.mode === "http" &&
            usernameCoveredOperations.has(row.operation)) ||
          (row.feature === "email-otp" &&
            emailOtpCoveredOperations.has(row.operation)) ||
          (row.feature === "phone-number" &&
            phoneNumberCoveredOperations.has(row.operation)) ||
          (row.feature === "magic-link" &&
            row.mode === "http" &&
            magicLinkCoveredOperations.has(row.operation)) ||
          (row.feature === "one-time-token" &&
            row.mode === "http" &&
            oneTimeTokenCoveredOperations.has(row.operation)) ||
          (row.feature === "api-key" &&
            (row.mode === "http" || row.mode === "library") &&
            apiKeyCoveredOperations.has(row.operation)) ||
          (row.feature === "jwt" &&
            (row.mode === "http" || row.mode === "library") &&
            jwtCoveredOperations.has(row.operation)) ||
          (row.feature === "passkey" &&
            row.mode === "http" &&
            passkeyCoveredOperations.has(row.operation)) ||
          (row.feature === "siwe" &&
            row.mode === "http" &&
            siweCoveredOperations.has(row.operation)) ||
          (row.feature === "device-authorization" &&
            row.mode === "http" &&
            deviceAuthorizationCoveredOperations.has(row.operation)) ||
          (row.feature === "oauth-provider" &&
            (row.mode === "http" || row.mode === "library") &&
            (oauthProviderCoveredOperations.has(row.operation) ||
              oauthTokenCoveredOperations.has(row.operation) ||
              oauthResourceCoveredOperations.has(row.operation))) ||
          (row.feature === "multi-session" &&
            row.mode === "http" &&
            multiSessionCoveredOperations.has(row.operation)) ||
          (row.feature === "custom-session" &&
            row.mode === "http" &&
            customSessionCoveredOperations.has(row.operation)) ||
          (row.feature === "core" &&
            row.mode === "option" &&
            additionalFieldsCoveredOperations.has(row.operation)) ||
          (row.feature === "sso" &&
            row.mode === "http" &&
            ssoCoveredOperations.has(row.operation)) ||
          (row.feature === "scim" &&
            (row.mode === "http" || row.mode === "library") &&
            scimCoveredOperations.has(row.operation)) ||
          (row.feature === "expo" &&
            row.mode === "http" &&
            expoCoveredOperations.has(row.operation)) ||
          (row.feature === "electron" &&
            row.mode === "http" &&
            electronCoveredOperations.has(row.operation)) ||
          (row.feature === "stripe" &&
            row.mode === "http" &&
            stripeCoveredOperations.has(row.operation)) ||
          (row.feature === "open-api" &&
            row.mode === "http" &&
            openApiCoveredOperations.has(row.operation)) ||
          isRedirectsCovered(row) ||
          row.mode === "option" ||
          row.mode === "allowed-value" ||
          row.mode === "security-test",
      ),
    ).toBe(true);
    expect(
      x.rows
        .filter(
          (row) =>
            !(
              row.feature === "core" &&
              (row.mode === "http" || row.mode === "library")
            ) &&
            !(row.feature === "social") &&
            !(row.feature === "one-tap" && row.operation === "oneTapCallback") &&
            !(
              row.feature === "two-factor" &&
              twoFactorCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "organization" &&
              (row.mode === "http" || row.mode === "library") &&
              organizationCoveredOperations.has(row.operation)
            ) &&
            !(row.feature === "generic-oauth" && row.mode === "preset") &&
            !(
              row.feature === "admin" &&
              row.mode === "http" &&
              adminCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "anonymous" &&
              row.mode === "http" &&
              anonymousCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "username" &&
              row.mode === "http" &&
              usernameCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "email-otp" &&
              emailOtpCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "phone-number" &&
              phoneNumberCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "magic-link" &&
              row.mode === "http" &&
              magicLinkCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "one-time-token" &&
              row.mode === "http" &&
              oneTimeTokenCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "api-key" &&
              (row.mode === "http" || row.mode === "library") &&
              apiKeyCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "jwt" &&
              (row.mode === "http" || row.mode === "library") &&
              jwtCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "passkey" &&
              row.mode === "http" &&
              passkeyCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "siwe" &&
              row.mode === "http" &&
              siweCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "device-authorization" &&
              row.mode === "http" &&
              deviceAuthorizationCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "oauth-provider" &&
              (row.mode === "http" || row.mode === "library") &&
              (oauthProviderCoveredOperations.has(row.operation) ||
                oauthTokenCoveredOperations.has(row.operation) ||
                oauthResourceCoveredOperations.has(row.operation))
            ) &&
            !(
              row.feature === "multi-session" &&
              row.mode === "http" &&
              multiSessionCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "custom-session" &&
              row.mode === "http" &&
              customSessionCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "core" &&
              row.mode === "option" &&
              additionalFieldsCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "sso" &&
              row.mode === "http" &&
              ssoCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "scim" &&
              (row.mode === "http" || row.mode === "library") &&
              scimCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "expo" &&
              row.mode === "http" &&
              expoCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "electron" &&
              row.mode === "http" &&
              electronCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "stripe" &&
              row.mode === "http" &&
              stripeCoveredOperations.has(row.operation)
            ) &&
            !(
              row.feature === "open-api" &&
              row.mode === "http" &&
              openApiCoveredOperations.has(row.operation)
            ) &&
            !isRedirectsCovered(row) &&
            row.mode !== "option" &&
            row.mode !== "allowed-value" &&
            row.mode !== "security-test",
        )
        .every((row) => row.status === "withheld"),
    ).toBe(true);
    expect(
      x.rows.filter((row) => row.mode === "security-test").every((row) => row.status === "covered"),
    ).toBe(true);
    expect(x.rows.filter((row) => row.status === "covered")).toHaveLength(494);
    expect(x.rows.filter((row) => row.status === "withheld")).toHaveLength(350);
    expect(x.rows.filter((row) => row.status === "uncovered")).toHaveLength(0);
  });

  it("keeps a committed per-row coverage matrix with configs, pairings, hosts and results", async () => {
    const x = await getSharedInventory();
    const matrixPath = resolve(compatRoot, "contracts/coverage-matrix.json");
    const matrix = JSON.parse(await readFile(matrixPath, "utf8")) as {
      schema: number;
      plan: string;
      betterAuth: { version: string; commit: string };
      claimBoundary: {
        fixtureOnly: boolean;
        productionInterop: boolean;
        securityParity: boolean;
        sessionAuthority: string;
        joseAlgorithms?: string;
        cryptoReview: string;
        scope: string;
        socialProviderModes: string;
        organization?: string;
        genericOAuth?: string;
        redirects?: string;
        admin?: string;
        accounts?: string;
        codes?: string;
        magicLink?: string;
        bearer?: string;
        oneTimeToken?: string;
        apiKey?: string;
        jwt?: string;
        passkey?: string;
        siwe?: string;
        deviceAuthorization?: string;
        oauthProvider?: string;
        oauthResource?: string;
        mcpCimd?: string;
        sso?: string;
        scim?: string;
        mobile?: string;
        stripe?: string;
        publicMetadata?: string;
        declarations?: string;
        bindings?: string;
        tools?: string;
        sessions?: string;
        checks?: string;
        withheldByDesign?: string;
        disclosedGaps?: string;
      };
      summary: {
        totalRows: number;
        coveredRows: number;
        withheldRows: number;
        uncoveredRows: number;
        pairings: string[];
        hosts: string[];
      };
      rows: Array<{
        feature: string;
        operation: string;
        visibility: string;
        method: string;
        path: string;
        mode: string;
        source: string;
        activation: string;
        schema: Record<string, string>;
        publicErrors: string[];
        status: "covered" | "withheld" | "uncovered";
        planGate: string;
        configs: string[];
        pairings: string[];
        hosts: string[];
        cases: string[];
        results: string;
        notes: string;
      }>;
    };
    expect(matrix.schema).toBe(1);
    expect(matrix.plan).toBe("2026-12-23-06-release");
    expect(matrix.betterAuth).toEqual({
      version: x.version,
      commit: x.commit,
    });
    expect(matrix.claimBoundary.fixtureOnly).toBe(true);
    expect(matrix.claimBoundary.productionInterop).toBe(false);
    expect(matrix.claimBoundary.securityParity).toBe(false);
    expect(matrix.claimBoundary.sessionAuthority).toMatch(/disableCookieCache|authoritative/i);
    expect(matrix.claimBoundary.cryptoReview).toMatch(/unaudited|review/i);
    expect(matrix.claimBoundary.socialProviderModes).toMatch(/clientAssertion/i);
    expect(matrix.claimBoundary.socialProviderModes).toMatch(/private_key_jwt/i);
    expect(matrix.claimBoundary.socialProviderModes).toMatch(/not covered|withheld/i);
    expect(matrix.claimBoundary.organization).toMatch(/37 organization/i);
    expect(matrix.claimBoundary.organization).toMatch(/single-winner|single winner/i);
    expect(matrix.claimBoundary.organization).toMatch(/teams|dynamic/i);
    expect(matrix.claimBoundary.organization).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.genericOAuth).toMatch(/10 generic-oauth/i);
    expect(matrix.claimBoundary.genericOAuth).toMatch(/plugin-export|JS package exports/i);
    expect(matrix.claimBoundary.genericOAuth).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.genericOAuth).toMatch(/not.*production|no production/i);
    expect(matrix.claimBoundary.redirects).toMatch(/popup/i);
    expect(matrix.claimBoundary.redirects).toMatch(/proxy/i);
    expect(matrix.claimBoundary.redirects).toMatch(/fixture-only/i);
    expect(matrix.claimBoundary.redirects).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.redirects).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.admin).toMatch(/15 admin/i);
    expect(matrix.claimBoundary.admin).toMatch(/ban wins|ban-wins/i);
    expect(matrix.claimBoundary.admin).toMatch(/impersonation/i);
    expect(matrix.claimBoundary.admin).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.admin).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.accounts).toMatch(/4 anonymous\/username/i);
    expect(matrix.claimBoundary.accounts).toMatch(/guest|anonymous/i);
    expect(matrix.claimBoundary.accounts).toMatch(/normalization|username/i);
    expect(matrix.claimBoundary.accounts).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.accounts).toMatch(/negative\/fractional/i);
    expect(matrix.claimBoundary.accounts).toMatch(/standalone|withhold/i);
    expect(matrix.claimBoundary.accounts).toMatch(/unique index|trigger-synchronized/i);
    expect(matrix.claimBoundary.accounts).toMatch(/non-string/i);
    expect(matrix.claimBoundary.accounts).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.codes).toMatch(/17 email-otp\/phone-number/i);
    expect(matrix.claimBoundary.codes).toMatch(/purpose-scoped|purpose/i);
    expect(matrix.claimBoundary.codes).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.codes).toMatch(/withheld|rejected/i);
    expect(matrix.claimBoundary.codes).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.magicLink).toMatch(/2 magic-link/i);
    expect(matrix.claimBoundary.magicLink).toMatch(/tagged|purpose/i);
    expect(matrix.claimBoundary.magicLink).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.magicLink).toMatch(/withheld|rejected/i);
    expect(matrix.claimBoundary.magicLink).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.bearer).toMatch(/Plan 05 Task 5\.1/i);
    expect(matrix.claimBoundary.bearer).toMatch(/hook/i);
    expect(matrix.claimBoundary.bearer).toMatch(/mixed-case|case-insensitive/i);
    expect(matrix.claimBoundary.bearer).toMatch(/set-auth-token/i);
    expect(matrix.claimBoundary.bearer).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.bearer).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.bearer).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.oneTimeToken).toMatch(/Plan 05 Task 5\.1/i);
    expect(matrix.claimBoundary.oneTimeToken).toMatch(/2 one-time-token/i);
    expect(matrix.claimBoundary.oneTimeToken).toMatch(/single-winner|single winner/i);
    expect(matrix.claimBoundary.oneTimeToken).toMatch(/verification/i);
    expect(matrix.claimBoundary.oneTimeToken).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.oneTimeToken).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.oneTimeToken).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/Plan 05 Task 5\.2/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/7 api-key/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/last-allowance|last allowance/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/organization_handle/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/exhausted/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/delet/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/settle window/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/tryAgainIn/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/configId null/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/duplicate/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/fails closed RATE_LIMITED/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.apiKey).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.scope).toMatch(/7 Plan 05 Task 5\.2 API-key/i);
    expect(matrix.claimBoundary.scope).toMatch(/4 Plan 05 Task 5\.3 JWT/i);
    expect(matrix.claimBoundary.scope).toMatch(/294\/844 covered rows/i);
    expect(matrix.claimBoundary.scope).toMatch(/4 Plan 06 Task 6\.1 Expo\/Electron/i);
    expect(matrix.claimBoundary.scope).toMatch(/7 Plan 06 Task 6\.2 Stripe/i);
    expect(matrix.claimBoundary.scope).toMatch(/2 Plan 06 Task 6\.3 OpenAPI/i);
    expect(matrix.claimBoundary.scope).toMatch(/26 Plan 05 Task 5\.13 SCIM/i);
    expect(matrix.claimBoundary.scope).toMatch(/7 Plan 05 Task 5\.9 OAuth protected resource/i);
    expect(matrix.claimBoundary.jwt).toMatch(/Plan 05 Task 5\.3/i);
    expect(matrix.claimBoundary.jwt).toMatch(/4 jwt rows/i);
    expect(matrix.claimBoundary.jwt).toMatch(/getJwks\/getToken/i);
    expect(matrix.claimBoundary.jwt).toMatch(/signJWT\/verifyJWT/i);
    expect(matrix.claimBoundary.jwt).toMatch(/purpose-separated|purpose separation/i);
    expect(matrix.claimBoundary.jwt).toMatch(/EdDSA|Ed25519/i);
    expect(matrix.claimBoundary.jwt).toMatch(/ES256/i);
    expect(matrix.claimBoundary.jwt).toMatch(/ES512/i);
    expect(matrix.claimBoundary.jwt).toMatch(/PS256/i);
    expect(matrix.claimBoundary.jwt).toMatch(/RS256/i);
    expect(matrix.claimBoundary.jwt).toMatch(/remoteUrl/i);
    expect(matrix.claimBoundary.jwt).toMatch(/matching pinned upstream/i);
    expect(matrix.claimBoundary.jwt).toMatch(/cross-host/i);
    expect(matrix.claimBoundary.jwt).toMatch(/large/i);
    expect(matrix.claimBoundary.jwt).toMatch(/chunked/i);
    expect(matrix.claimBoundary.jwt).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.jwt).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.jwt).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.passkey).toMatch(/Plan 05 Task 5\.4/i);
    expect(matrix.claimBoundary.passkey).toMatch(/7 passkey/i);
    expect(matrix.claimBoundary.passkey).toMatch(/virtual authenticator|CDP/i);
    expect(matrix.claimBoundary.passkey).toMatch(/cross-host|crossing hosts/i);
    expect(matrix.claimBoundary.passkey).toMatch(/CBOR|COSE/i);
    expect(matrix.claimBoundary.passkey).toMatch(/challenge race|single-use/i);
    expect(matrix.claimBoundary.passkey).toMatch(/stale.*counter/i);
    expect(matrix.claimBoundary.passkey).toMatch(/none\/packed\/fido-u2f/i);
    expect(matrix.claimBoundary.passkey).toMatch(/vendor|tpm/i);
    expect(matrix.claimBoundary.passkey).toMatch(/mapped\/UUID\/serial\/configured|schema CLI/i);
    expect(matrix.claimBoundary.passkey).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.passkey).toMatch(/typed façades|typed facades/i);
    expect(matrix.claimBoundary.passkey).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.passkey).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.passkey).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.scope).toMatch(/7 Plan 05 Task 5\.4 Passkey/i);
    expect(matrix.claimBoundary.siwe).toMatch(/Plan 05 Task 5\.5/i);
    expect(matrix.claimBoundary.siwe).toMatch(/3 SIWE/i);
    expect(matrix.claimBoundary.siwe).toMatch(/Keccak-256/i);
    expect(matrix.claimBoundary.siwe).toMatch(/EIP-191/i);
    expect(matrix.claimBoundary.siwe).toMatch(/secp256k1/i);
    expect(matrix.claimBoundary.siwe).toMatch(/atomic|single-use/i);
    expect(matrix.claimBoundary.siwe).toMatch(/race|single winner/i);
    expect(matrix.claimBoundary.siwe).toMatch(/ERC-4361/i);
    expect(matrix.claimBoundary.siwe).toMatch(/email|ENS/i);
    expect(matrix.claimBoundary.siwe).toMatch(/schema CLI|mapped\/UUID\/serial\/configured/i);
    expect(matrix.claimBoundary.siwe).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.siwe).toMatch(/typed façades|typed facades/i);
    expect(matrix.claimBoundary.siwe).toMatch(/EIP-1271|uncovered|withheld/i);
    expect(matrix.claimBoundary.siwe).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.siwe).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.scope).toMatch(/3 Plan 05 Task 5\.5 SIWE/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/Plan 05 Task 5\.6/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/5 device-authorization/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/poll-then-approve|RFC 8628/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/single-use|atomic/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/single winner|race/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/normalization|user-code/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/slow_down|throttl/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/revocation|cookie-cache/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/schema CLI|mapped\/UUID\/serial\/configured/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/typed façades|typed facades/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.deviceAuthorization).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/Plan 05 Task 5\.7/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/22 oauth-provider/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/Plan 05 Task 5\.8/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/30 oauth-provider/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/pairwise/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/DPoP/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/backchannel/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/refresh/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/device/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/consent-switches-hosts|consent switches hosts/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/well-known|discovery/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/loopback|redirect/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/prompt|continue|stale/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/claims/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/consent CRUD|persisted consent/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/key rotation|jti/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/mapped\/UUID\/serial\/configured|schema CLI/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/typed fa[çc]ades|typed facades/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.scope).toMatch(/22 Plan 05 Task 5\.7 OAuth provider/i);
    expect(matrix.claimBoundary.scope).toMatch(/8 Plan 05 Task 5\.8 OAuth token lifecycle/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/Plan 05 Task 5\.9/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/7 oauth-provider protected-resource/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/one-audience/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/200.*401.*403|insufficient_scope/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/RFC 8707/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/RFC 9728/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/require_resource/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/DPoP/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/mapped\/UUID\/serial\/configured|schema CLI/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/typed fa[çc]ades|typed facades/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.oauthResource).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.oauthResource).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/Plan 05 Task 5\.10/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/mcp\.blood|cimd\.blood|compat\/cases\/mcp\.test\.ts/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/200.*401|insufficient_scope/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/stale-if-error/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/coalesc|single-flight/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/clientDiscoveryId|ownership|registration source/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/mapped\/UUID\/serial\/configured|schema CLI/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/typed.*fa[çc]ades|typed facades/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/terminal-failure|terminal failure/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/LRU|maxCacheEntries/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/refreshTokenReuseInterval|refresh reuse/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.mcpCimd).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.mcpCimd).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.sso).toMatch(/Plan 05 Task 5\.11/i);
    expect(matrix.claimBoundary.sso).toMatch(/Plan 05 Task 5\.12/i);
    expect(matrix.claimBoundary.sso).toMatch(/16 sso/i);
    expect(matrix.claimBoundary.sso).toMatch(/domain proof to login/i);
    expect(matrix.claimBoundary.sso).toMatch(/controlled.*DNS|UDP DNS/i);
    expect(matrix.claimBoundary.sso).toMatch(/controlled.*OIDC|OIDC.*peer/i);
    expect(matrix.claimBoundary.sso).toMatch(/redact|mask/i);
    expect(matrix.claimBoundary.sso).toMatch(/every parsed domain|every domain/i);
    expect(matrix.claimBoundary.sso).toMatch(/lock|race/i);
    expect(matrix.claimBoundary.sso).toMatch(/replacement/i);
    expect(matrix.claimBoundary.sso).toMatch(/missing.*TXT|missing\/wrong-token/i);
    expect(matrix.claimBoundary.sso).toMatch(/wrong issuer|issuer mismatch/i);
    expect(matrix.claimBoundary.sso).toMatch(/denied.*link/i);
    expect(matrix.claimBoundary.sso).toMatch(/shared callback|callback paths/i);
    expect(matrix.claimBoundary.sso).toMatch(/mapped\/UUID\/serial\/configured|schema CLI/i);
    expect(matrix.claimBoundary.sso).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.sso).toMatch(/typed.*fa[çc]ades|typed facades/i);
    expect(matrix.claimBoundary.sso).toMatch(/SAML/i);
    expect(matrix.claimBoundary.sso).toMatch(/bound-assertion|bound assertion/i);
    expect(matrix.claimBoundary.sso).toMatch(/exc-c14n|canonicalization/i);
    expect(matrix.claimBoundary.sso).toMatch(/XMLDSig/i);
    expect(matrix.claimBoundary.sso).toMatch(/XMLEnc|encrypted assertion/i);
    expect(matrix.claimBoundary.sso).toMatch(/Single Logout|SLO/i);
    expect(matrix.claimBoundary.sso).toMatch(/replay/i);
    expect(matrix.claimBoundary.sso).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.sso).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.sso).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.sso).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/SSO disclosures/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/SAML/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/SSO JavaScript/i);
    expect(matrix.claimBoundary.sso).toMatch(/SELECT FOR UPDATE|transaction-held/i);
    expect(matrix.claimBoundary.sso).toMatch(/random.*transaction ID|random per-query DNS transaction IDs/i);
    expect(matrix.claimBoundary.sso).toMatch(/response ID\/question|question\/type\/class/i);
    expect(matrix.claimBoundary.sso).toMatch(/relative endpoint/i);
    expect(matrix.claimBoundary.sso).toMatch(/runtime endpoint revalidation|resolved-address/i);
    expect(matrix.claimBoundary.sso).toMatch(/overrideUserInfo/i);
    expect(matrix.claimBoundary.sso).toMatch(/defaultSSO/i);
    expect(matrix.claimBoundary.sso).toMatch(/additionalFields/i);
    expect(matrix.claimBoundary.sso).toMatch(/by-domain|verified-domain assignment/i);
    expect(matrix.claimBoundary.sso).toMatch(/does not send a nonce/i);
    expect(matrix.claimBoundary.sso).toMatch(/complete ErrorSpecs/i);
    expect(matrix.claimBoundary.sso).not.toMatch(/ID-token verification \(issuer\/audience\/azp\/nonce/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/SSO fix-round disclosures/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/secondaryStorage/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/defaultSSO.*SAML/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/additionalFields/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/IPv4 resolver/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/does not send an ID-token nonce/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/provider lock serialization test uses a separate host\/process/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/lock SQL errors now fail closed as 500/i);
    expect(matrix.claimBoundary.disclosedGaps).not.toMatch(/CIMD remains uncovered\/not claimed/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/MCP\/CIMD disclosures/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/synchronous\/blocking/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/process-local/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/IMF-fixdate/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/allow_private_ips/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/direct\/facade|direct and facade/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/MCP\/CIMD/i);
    expect(matrix.claimBoundary.scim).toMatch(/Plan 05 Task 5\.13/i);
    expect(matrix.claimBoundary.scim).toMatch(/26.*(HTTP|library)|17 HTTP/i);
    expect(matrix.claimBoundary.scim).toMatch(/compat\/cases\/scim\.test\.ts/i);
    expect(matrix.claimBoundary.scim).toMatch(/201.*409|uniqueness/i);
    expect(matrix.claimBoundary.scim).toMatch(/restoredMembers|decommission/i);
    expect(matrix.claimBoundary.scim).toMatch(/mapped\/UUID\/serial\/configured|schema CLI/i);
    expect(matrix.claimBoundary.scim).toMatch(/disabled sibling/i);
    expect(matrix.claimBoundary.scim).toMatch(/typed.*fa[çc]ades|typed facades/i);
    expect(matrix.claimBoundary.scim).toMatch(/uncovered|withheld/i);
    expect(matrix.claimBoundary.scim).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.scim).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.scim).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/SCIM disclosures/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/verifyBearerToken|verify bearer/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/resolveUser|reconcileUser/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/Okta|Google/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/SAML/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/SCIM JavaScript/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/verifyBearerToken/i);
    expect(matrix.claimBoundary.mobile).toMatch(/Plan 06 Task 6\.1/i);
    expect(matrix.claimBoundary.mobile).toMatch(/4 native-client HTTP/i);
    expect(matrix.claimBoundary.mobile).toMatch(/compat\/cases\/mobile\.test\.ts/i);
    expect(matrix.claimBoundary.mobile).toMatch(/PKCE S256/i);
    expect(matrix.claimBoundary.mobile).toMatch(/untrusted custom-scheme/i);
    expect(matrix.claimBoundary.mobile).toMatch(/28 Expo\/Electron JavaScript/i);
    expect(matrix.claimBoundary.mobile).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.mobile).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.mobile).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/Expo and Electron JavaScript/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/Expo\/Electron disclosures/i);
    expect(matrix.claimBoundary.stripe).toMatch(/Plan 06 Task 6\.2/i);
    expect(matrix.claimBoundary.stripe).toMatch(/7 Stripe HTTP/i);
    expect(matrix.claimBoundary.stripe).toMatch(/compat\/cases\/stripe\.test\.ts/i);
    expect(matrix.claimBoundary.stripe).toMatch(/compat\/peers\/stripe\.ts/i);
    expect(matrix.claimBoundary.stripe).toMatch(/std\.crypto\.ct_eq/i);
    expect(matrix.claimBoundary.stripe).toMatch(/whitespace-reformatted JSON/i);
    expect(matrix.claimBoundary.stripe).toMatch(/6 @better-auth\/stripe JavaScript/i);
    expect(matrix.claimBoundary.stripe).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.stripe).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.stripe).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/6 @better-auth\/stripe JavaScript/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/Stripe disclosures:/i);
    const stripeRows = matrix.rows.filter((row) => row.feature === "stripe");
    expect(stripeRows).toHaveLength(13);
    expect(stripeRows.filter((row) => row.status === "covered")).toHaveLength(7);
    expect(stripeRows.filter((row) => row.status === "withheld")).toHaveLength(6);
    expect(matrix.claimBoundary.publicMetadata).toMatch(/Plan 06 Task 6\.3/i);
    expect(matrix.claimBoundary.publicMetadata).toMatch(/2 OpenAPI HTTP/i);
    expect(matrix.claimBoundary.publicMetadata).toMatch(/compat\/cases\/public_metadata\.test\.ts/i);
    expect(matrix.claimBoundary.publicMetadata).toMatch(/\/set-password/i);
    expect(matrix.claimBoundary.publicMetadata).toMatch(/29 @better-auth\/i18n/i);
    expect(matrix.claimBoundary.publicMetadata).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.publicMetadata).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.bindings).toMatch(/Plan 06 Task 6\.5/i);
    expect(matrix.claimBoundary.bindings).toMatch(/vanilla.*react.*vue.*svelte.*solid.*lynx/i);
    expect(matrix.claimBoundary.bindings).toMatch(/node.*next-js.*svelte-kit.*solid-start.*tanstack-start.*tanstack-start-solid/i);
    expect(matrix.claimBoundary.bindings).toMatch(/Set-Cookie/i);
    expect(matrix.claimBoundary.bindings).toMatch(/without comma-combining/i);
    expect(matrix.claimBoundary.bindings).toMatch(/parseSetCookieHeader/i);
    expect(matrix.claimBoundary.bindings).toMatch(/without installing full framework server runtimes/i);
    expect(matrix.claimBoundary.bindings).toMatch(/compat\/cases\/bindings\.test\.ts/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/Bindings\/SSR disclosures:/i);
    expect(matrix.claimBoundary.bindings).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.bindings).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.tools).toMatch(/Plan 06 Task 6\.6/i);
    expect(matrix.claimBoundary.tools).toMatch(/bloody_auth_admin\.main/i);
    expect(matrix.claimBoundary.tools).toMatch(/compat\/probes\/helpers\.blood/i);
    expect(matrix.claimBoundary.tools).toMatch(/fixture_login/i);
    expect(matrix.claimBoundary.tools).toMatch(/compat\/cases\/tools\.test\.ts/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/Tools\/test-utils disclosures:/i);
    expect(matrix.claimBoundary.tools).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.tools).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/test-utils JavaScript/i);
    const testUtilsRows = matrix.rows.filter((row) => row.feature === "test-utils");
    expect(testUtilsRows).toHaveLength(1);
    expect(testUtilsRows.every((row) => row.status === "withheld")).toBe(true);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/openAPI/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/29 @better-auth\/i18n/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/i18n\/OpenAPI disclosures:/i);
    const openApiRows = matrix.rows.filter((row) => row.feature === "open-api");
    expect(openApiRows).toHaveLength(3);
    expect(openApiRows.filter((row) => row.status === "covered")).toHaveLength(2);
    expect(openApiRows.filter((row) => row.status === "withheld")).toHaveLength(1);
    const i18nRows = matrix.rows.filter((row) => row.feature === "i18n");
    expect(i18nRows).toHaveLength(29);
    expect(i18nRows.every((row) => row.status === "withheld")).toBe(true);
    expect(matrix.claimBoundary.oauthProvider).toMatch(/Plan 05 Tasks 5\.9\/5\.10/i);
    expect(matrix.claimBoundary.oauthProvider).not.toMatch(
      /CIMD remains uncovered|resources\/CIMD remain uncovered|CIMD\/backchannel-logout behavior is not implemented/i,
    );
    const matrixText = JSON.stringify(matrix);
    for (const stale of [
      /CIMD remains uncovered/i,
      /CIMD remain uncovered/i,
      /resources\/CIMD remain uncovered/i,
      /CIMD\/backchannel-logout behavior is not implemented/i,
      /CIMD[^.]{0,40}uncovered\/not claimed/i,
    ]) {
      expect(matrixText, String(stale)).not.toMatch(stale);
    }
    const oauth2CoveredRows = matrix.rows.filter(
      (row) =>
        row.feature === "oauth-provider" &&
        row.operation.startsWith("oauth2") &&
        row.status === "covered",
    );
    expect(oauth2CoveredRows.length).toBeGreaterThanOrEqual(8);
    for (const row of oauth2CoveredRows) {
      expect(row.notes, row.operation).toMatch(/Task 5\.9/i);
      expect(row.notes, row.operation).toMatch(/Task 5\.10/i);
      expect(row.notes, row.operation).not.toMatch(/resources\/CIMD remain uncovered/i);
    }
    const mcpCimdRows = matrix.rows.filter((row) => row.feature === "mcp" || row.feature === "cimd");
    expect(mcpCimdRows.length).toBeGreaterThanOrEqual(14);
    for (const row of mcpCimdRows) {
      expect(row.status, row.operation).toBe("withheld");
      expect(row.results, row.operation).toBe("not-run");
      expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.10/);
      expect(row.notes, row.operation).toMatch(/withheld/i);
      expect(row.notes, row.operation).toMatch(/JavaScript/i);
    }
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/OAuth provider discloses/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/oauth_provider_device_grant/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.oauthProvider).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.disclosedGaps).not.toMatch(/later Plan|later protocol|deferred to later/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/OAuth-provider|OAuth provider/i);
    expect(matrix.claimBoundary.scope).toMatch(/5 Plan 05 Task 5\.6 Device authorization/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/device-authorization|Device-authorization/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/EIP-1271/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/Passkey vendor trust-anchor|passkey vendor/i);
    expect(matrix.claimBoundary.joseAlgorithms).toMatch(/EdDSA|Ed25519/i);
    expect(matrix.claimBoundary.joseAlgorithms).toMatch(/ES256/i);
    expect(matrix.claimBoundary.joseAlgorithms).toMatch(/ES512/i);
    expect(matrix.claimBoundary.joseAlgorithms).toMatch(/PS256/i);
    expect(matrix.claimBoundary.joseAlgorithms).toMatch(/RS256/i);
    expect(matrix.claimBoundary.joseAlgorithms).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/API-key/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/exhausted/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/tryAgainIn/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/JWT/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/keyPairConfigs|lazy-mint/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/plugin\/client\/package exports/i);
    expect(matrix.claimBoundary.sessions).toMatch(/6 session\/projection/i);
    expect(matrix.claimBoundary.sessions).toMatch(/multi-session/i);
    expect(matrix.claimBoundary.sessions).toMatch(/last-login-method/i);
    expect(matrix.claimBoundary.sessions).toMatch(/additional field/i);
    expect(matrix.claimBoundary.sessions).toMatch(/custom-session/i);
    expect(matrix.claimBoundary.sessions).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.sessions).toMatch(/withheld|rejected/i);
    expect(matrix.claimBoundary.sessions).toMatch(/no production|not.*production/i);
    expect(matrix.claimBoundary.sessions).toMatch(/fault-injected|fault injection/i);
    expect(matrix.claimBoundary.sessions).toMatch(/after-hook.*lookup/i);
    expect(matrix.claimBoundary.sessions).toMatch(/preserv/i);
    expect(matrix.claimBoundary.sessions).toMatch(/phone.*2FA.*admin|2FA.*admin/i);
    expect(matrix.claimBoundary.sessions).toMatch(/Unicode uppercase/i);
    expect(matrix.claimBoundary.socialProviderModes).toMatch(/client_secret_post/i);
    expect(matrix.claimBoundary.socialProviderModes).toMatch(/server_context_json/i);
    expect(matrix.claimBoundary.socialProviderModes).toMatch(/untested/i);
    expect(matrix.claimBoundary.codes).toMatch(/verification\.update/i);
    expect(matrix.claimBoundary.codes).toMatch(/empty 500/i);
    expect(matrix.claimBoundary.codes).toMatch(/original update payload/i);
    expect(matrix.claimBoundary.organization).toMatch(/Hook data-return mutations are covered/i);
    expect(matrix.claimBoundary.organization).toMatch(/invitation custom id/i);
    expect(matrix.claimBoundary.organization).toMatch(/organization_before_hooks_patch/i);
    expect(matrix.claimBoundary.redirects).toMatch(/link-session DB lookup errors propagate/i);
    expect(matrix.claimBoundary.redirects).toMatch(/state-generation failures retain/i);
    expect(matrix.claimBoundary.redirects).toMatch(/real bearer feature/i);
    expect(matrix.claimBoundary.redirects).toMatch(/legacy manual OAuthPopupSettings\.bearer_plugin_enabled/i);
    expect(matrix.claimBoundary.redirects).toMatch(/hasPlugin\("bearer"\)|hasPlugin/i);
    expect(matrix.claimBoundary.redirects).toMatch(/stderr/i);
    expect(matrix.claimBoundary.sessionAuthority).not.toMatch(/Plan 0|tracked to/i);
    expect(matrix.claimBoundary.joseAlgorithms).not.toMatch(/Plan 0|blocked until/i);
    expect(matrix.claimBoundary.codes).not.toMatch(/Plan 06 Task 6\.7/);
    expect(matrix.claimBoundary.organization).not.toMatch(/Plan 06 Task 6\.7/);
    expect(matrix.claimBoundary.redirects).not.toMatch(/Plan 06 Task 6\.9/);
    expect(matrix.claimBoundary.sessions).not.toMatch(/Plan 06 Task 6\.9/);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/withheld/i);
    expect(matrix.claimBoundary.withheldByDesign).toMatch(/unaudited/i);
    expect(matrix.claimBoundary.withheldByDesign).not.toMatch(/Plan 0/);
    expect(matrix.claimBoundary.withheldByDesign).not.toMatch(/verification\.update/);
    expect(matrix.claimBoundary.withheldByDesign).not.toMatch(/hook data/i);
    expect(matrix.claimBoundary.withheldByDesign).not.toMatch(/magic-link|banned OAuth|fault-injected/i);
    expect(matrix.claimBoundary.disclosedGaps).not.toMatch(/non-RS256/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/session\.create\.before/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/post-consume/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/banned OAuth\/magic-link\/email-verification/i);
    expect(matrix.claimBoundary.disclosedGaps).toMatch(/phone OTP concurrent-winner/i);
    expect(matrix.claimBoundary.disclosedGaps).not.toMatch(/Plan 0/);
    expect(matrix.claimBoundary.checks).toMatch(/captcha/i);
    expect(matrix.claimBoundary.checks).toMatch(/haveibeenpwned|have-i-been-pwned/i);
    expect(matrix.claimBoundary.checks).toMatch(/BotID|botid/i);
    expect(matrix.claimBoundary.checks).toMatch(/uncovered/i);
    expect(matrix.claimBoundary.checks).toMatch(/withheld|rejected/i);
    expect(matrix.claimBoundary.checks).toMatch(/281\/844 covered rows/i);
    expect(matrix.claimBoundary.checks).not.toMatch(/249\/844|239\/844|232\/844|224\/844|202\/844|197\/844|194\/844|187\/844|183\/844|176\/844|174\/844/);
    expect(matrix.claimBoundary.checks).toMatch(/no production|not.*production/i);
    expect(matrix.rows.every((row) => !/Deferred to Plans/i.test(row.notes))).toBe(
      true,
    );
    const allPairings = [
      "upstream/upstream",
      "blood/blood:embedded",
      "blood/blood:standalone",
      "upstream/blood:embedded",
      "upstream/blood:standalone",
      "blood/upstream:embedded",
      "blood/upstream:standalone",
    ];
    const allHosts = ["upstream", "blood:embedded", "blood:standalone"];
    const scimRows = matrix.rows.filter((row) => row.feature === "scim");
    expect(scimRows).toHaveLength(32);
    const scimPackageRows = new Set([
      ".",
      "SCIM_MANAGED_CREATION_REQUEST_ID_CONFLICT",
      "SCIM_REQUIRES_NATIVE_TRANSACTIONS",
      "acquireActiveSCIMUserLink",
      "package",
      "scim",
    ]);
    for (const row of scimRows) {
      if (row.mode === "http" || row.mode === "library") {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("05");
        expect(row.configs, row.operation).toContain("scim");
        expect(row.cases, row.operation).toContain("compat/cases/scim.test.ts");
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.13/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(scimPackageRows.has(row.operation), row.operation).toBe(true);
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.13/);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/JavaScript/i);
      }
    }
    expect(matrix.summary.pairings).toEqual(allPairings);
    expect(matrix.summary.hosts).toEqual(allHosts);
    expect(matrix.summary.totalRows).toBe(x.rows.length);
    expect(matrix.summary.coveredRows).toBe(494);
    expect(matrix.summary.withheldRows).toBe(350);
    expect(matrix.summary.uncoveredRows).toBe(0);
    expect(
      matrix.summary.coveredRows +
        matrix.summary.withheldRows +
        matrix.summary.uncoveredRows,
    ).toBe(x.rows.length);
    const actualCoveredRows = matrix.rows.filter(
      (row) => row.status === "covered",
    );
    const actualWithheldRows = matrix.rows.filter(
      (row) => row.status === "withheld",
    );
    const actualUncoveredRows = matrix.rows.filter(
      (row) => row.status === "uncovered",
    );
    expect(matrix.summary.coveredRows).toBe(actualCoveredRows.length);
    expect(matrix.summary.withheldRows).toBe(actualWithheldRows.length);
    expect(matrix.summary.uncoveredRows).toBe(actualUncoveredRows.length);
    const mobileRows = matrix.rows.filter(
      (row) => row.feature === "expo" || row.feature === "electron",
    );
    expect(mobileRows).toHaveLength(32);
    expect(mobileRows.filter((row) => row.status === "covered")).toHaveLength(4);
    expect(mobileRows.filter((row) => row.status === "withheld")).toHaveLength(28);
    for (const row of mobileRows) {
      if (row.mode === "http") {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("06");
        expect(row.cases, row.operation).toEqual(["compat/cases/mobile.test.ts"]);
        expect(row.results, row.operation).toBe("passed");
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.notes, row.operation).toMatch(/Plan 06 Task 6\.1/);
        expect(row.notes, row.operation).toMatch(/withheld/i);
      }
    }
    const keyOf = (row: {
      feature: string;
      operation: string;
      visibility: string;
      method: string;
      path: string;
      mode: string;
    }) =>
      [row.feature, row.operation, row.visibility, row.method, row.path, row.mode].join(
        "\u0000",
      );
    const matrixByKey = new Map(matrix.rows.map((row) => [keyOf(row), row]));
    expect(matrixByKey.size).toBe(x.rows.length);
    for (const row of x.rows) {
      const entry = matrixByKey.get(keyOf(row));
      expect(entry, keyOf(row)).toBeDefined();
      expect(entry?.source).toBe(row.source);
      expect(entry?.activation).toBe(row.activation);
      expect(entry?.schema).toEqual(row.schema);
      expect(entry?.publicErrors).toEqual(row.publicErrors);
      expect(entry?.status).toBe(row.status);
      if (row.status === "covered") {
        expect(["03", "04", "05", "06", "07", "08"]).toContain(entry?.planGate ?? "");
        expect(entry?.results).toBe("passed");
        expect(entry?.configs.length).toBeGreaterThan(0);
        expect(entry?.cases.length).toBeGreaterThan(0);
        expect(entry?.pairings).toEqual(allPairings);
        expect(entry?.hosts).toEqual(allHosts);
        expect(entry?.notes).toMatch(/Plan 0[345678]/);
      } else if (row.status === "withheld") {
        expect(entry?.results).toBe("not-run");
        expect(entry?.configs).toEqual([]);
        expect(entry?.pairings).toEqual([]);
        expect(entry?.hosts).toEqual([]);
        expect(entry?.cases).toEqual([]);
        expect(entry?.notes).toMatch(/withheld/i);
      } else {
        expect(entry?.results).toBe("not-run");
        expect(entry?.configs).toEqual([]);
        expect(entry?.pairings).toEqual([]);
        expect(entry?.hosts).toEqual([]);
        expect(entry?.cases).toEqual([]);
        expect(entry?.planGate).not.toBe("03");
        expect(entry?.notes).toMatch(/uncovered/i);
      }
    }
    const socialRows = matrix.rows.filter((row) => row.feature === "social");
    expect(socialRows).toHaveLength(36);
    expect(socialRows.every((row) => row.status === "covered")).toBe(true);
    expect(
      socialRows.every(
        (row) =>
          row.planGate === "04" &&
          row.configs.includes("social") &&
          row.cases.includes("compat/cases/social.test.ts") &&
          row.results === "passed",
      ),
    ).toBe(true);
    for (const provider of ["microsoft", "vercel"]) {
      const row = socialRows.find((candidate) => candidate.operation === provider);
      expect(row?.notes, provider).toMatch(/clientAssertion|private_key_jwt/i);
      expect(row?.notes, provider).toMatch(/rejected|withheld/i);
      expect(row?.notes, provider).toMatch(/not covered/i);
    }
    for (const provider of ["cloudflare", "cognito"]) {
      const row = socialRows.find((candidate) => candidate.operation === provider);
      expect(row?.notes, provider).toMatch(/secretless/i);
    }
    const cloudflareRow = socialRows.find(
      (candidate) => candidate.operation === "cloudflare",
    );
    expect(cloudflareRow?.notes).toMatch(/client_secret_post/i);
    expect(cloudflareRow?.notes).toMatch(/Vercel client_secret_post.*untested/i);
    const oneTapCallback = matrix.rows.find(
      (row) =>
        row.feature === "one-tap" && row.operation === "oneTapCallback",
    );
    expect(oneTapCallback?.status).toBe("covered");
    expect(oneTapCallback?.planGate).toBe("04");
    expect(oneTapCallback?.cases).toContain("compat/cases/social.test.ts");
    const oneTapPlugin = matrix.rows.find(
      (row) => row.feature === "one-tap" && row.operation === "oneTap",
    );
    expect(oneTapPlugin?.status).toBe("withheld");
    const twoFactorRows = matrix.rows.filter(
      (row) => row.feature === "two-factor",
    );
    expect(twoFactorRows).toHaveLength(15);
    const twoFactorOperations = new Set([
      "disableTwoFactor",
      "enableTwoFactor",
      "generateBackupCodes",
      "generateTOTP",
      "getTOTPURI",
      "send2FaOTP",
      "verifyBackupCode",
      "verifyOTP",
      "verifyTOTP",
      "viewBackupCodes",
    ]);
    for (const row of twoFactorRows) {
      if (twoFactorOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("two_factor");
        expect(row.cases, row.operation).toContain(
          "compat/cases/two_factor.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.2/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
      }
    }
    const organizationRows = matrix.rows.filter(
      (row) => row.feature === "organization",
    );
    expect(organizationRows).toHaveLength(45);
    const organizationTask44Operations = new Set([
      "addTeamMember",
      "createOrgRole",
      "createTeam",
      "deleteOrgRole",
      "getOrgRole",
      "listOrgRoles",
      "listOrganizationTeams",
      "listTeamMembers",
      "listUserTeams",
      "removeTeam",
      "removeTeamMember",
      "setActiveTeam",
      "updateOrgRole",
      "updateTeam",
    ]);
    for (const row of organizationRows) {
      const operationRow =
        (row.mode === "http" || row.mode === "library") &&
        organizationCoveredOperations.has(row.operation);
      if (operationRow && organizationTask44Operations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("teams");
        expect(row.cases, row.operation).toContain(
          "compat/cases/teams.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.4/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else if (operationRow) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("organization");
        expect(row.cases, row.operation).toContain(
          "compat/cases/organization.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.3/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
      }
    }
    const genericOAuthRows = matrix.rows.filter(
      (row) => row.feature === "generic-oauth",
    );
    expect(genericOAuthRows).toHaveLength(21);
    for (const row of genericOAuthRows) {
      if (row.mode === "preset") {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("generic_oauth");
        expect(row.cases, row.operation).toContain(
          "compat/cases/generic_oauth.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.5/);
        expect(row.notes, row.operation).toMatch(/fixture-only/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/JS|JavaScript/);
      }
    }
    const adminRows = matrix.rows.filter((row) => row.feature === "admin");
    expect(adminRows).toHaveLength(18);
    for (const row of adminRows) {
      if (row.mode === "http" && adminCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("admin");
        expect(row.cases, row.operation).toContain("compat/cases/admin.test.ts");
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.7/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
      }
    }
    const anonymousRows = matrix.rows.filter(
      (row) => row.feature === "anonymous",
    );
    expect(anonymousRows).toHaveLength(5);
    for (const row of anonymousRows) {
      if (row.mode === "http" && anonymousCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("anonymous");
        expect(row.cases, row.operation).toContain(
          "compat/cases/accounts.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.8/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
      }
    }
    const emailOtpRows = matrix.rows.filter(
      (row) => row.feature === "email-otp",
    );
    expect(emailOtpRows).toHaveLength(14);
    for (const row of emailOtpRows) {
      if (emailOtpCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("codes");
        expect(row.cases, row.operation).toContain("compat/cases/codes.test.ts");
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.9/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
      }
    }
    const phoneNumberRows = matrix.rows.filter(
      (row) => row.feature === "phone-number",
    );
    expect(phoneNumberRows).toHaveLength(9);
    for (const row of phoneNumberRows) {
      if (phoneNumberCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("codes");
        expect(row.cases, row.operation).toContain("compat/cases/codes.test.ts");
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.9/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
      }
    }
    const magicLinkRows = matrix.rows.filter(
      (row) => row.feature === "magic-link",
    );
    expect(magicLinkRows).toHaveLength(4);
    for (const row of magicLinkRows) {
      if (row.mode === "http" && magicLinkCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("magic_link");
        expect(row.cases, row.operation).toContain(
          "compat/cases/magic_link.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.10/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/JS|JavaScript/);
      }
    }
    const oneTimeTokenRows = matrix.rows.filter(
      (row) => row.feature === "one-time-token",
    );
    expect(oneTimeTokenRows).toHaveLength(4);
    for (const row of oneTimeTokenRows) {
      if (row.mode === "http" && oneTimeTokenCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("05");
        expect(row.configs, row.operation).toContain("one_time_token");
        expect(row.cases, row.operation).toContain(
          "compat/cases/one_time_token.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.1/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.1/);
        expect(row.notes, row.operation).toMatch(/JS|JavaScript/i);
      }
    }
    const apiKeyRows = matrix.rows.filter((row) => row.feature === "api-key");
    expect(apiKeyRows).toHaveLength(17);
    for (const row of apiKeyRows) {
      if (
        (row.mode === "http" || row.mode === "library") &&
        apiKeyCoveredOperations.has(row.operation)
      ) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("05");
        expect(row.configs, row.operation).toContain("api_key");
        expect(row.cases, row.operation).toContain(
          "compat/cases/api_key.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.2/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.2/);
        expect(row.notes, row.operation).toMatch(/JS|JavaScript/i);
      }
    }
    const jwtRows = matrix.rows.filter((row) => row.feature === "jwt");
    expect(jwtRows).toHaveLength(13);
    for (const row of jwtRows) {
      if (
        (row.mode === "http" || row.mode === "library") &&
        jwtCoveredOperations.has(row.operation)
      ) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("05");
        expect(row.configs, row.operation).toContain("jwt");
        expect(row.cases, row.operation).toContain("compat/cases/jwt.test.ts");
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.3/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
        expect(row.notes, row.operation).toMatch(/fixture-only/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.3/);
        expect(row.notes, row.operation).toMatch(/JS|JavaScript/i);
      }
    }
    const bearerRows = matrix.rows.filter((row) => row.feature === "bearer");
    expect(bearerRows).toHaveLength(1);
    expect(bearerRows[0]!.status).toBe("withheld");
    expect(bearerRows[0]!.results).toBe("not-run");
    expect(bearerRows[0]!.notes).toMatch(/Plan 05 Task 5\.1/);
    expect(bearerRows[0]!.notes).toMatch(/hook/i);
    expect(bearerRows[0]!.notes).toMatch(/withheld/i);
    const multiSessionRows = matrix.rows.filter(
      (row) => row.feature === "multi-session",
    );
    expect(multiSessionRows).toHaveLength(7);
    for (const row of multiSessionRows) {
      if (row.mode === "http" && multiSessionCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("sessions");
        expect(row.cases, row.operation).toContain("compat/cases/sessions.test.ts");
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.11/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/JS|JavaScript/);
      }
    }
    const lastLoginMethodRows = matrix.rows.filter(
      (row) => row.feature === "last-login-method",
    );
    expect(lastLoginMethodRows).toHaveLength(2);
    for (const row of lastLoginMethodRows) {
      expect(row.status, row.operation).toBe("withheld");
      expect(row.results, row.operation).toBe("not-run");
      expect(row.configs, row.operation).toEqual([]);
      expect(row.notes, row.operation).toMatch(/withheld/i);
      expect(row.notes, row.operation).toMatch(/JS|JavaScript/);
      expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.11/);
    }
    const customSessionRows = matrix.rows.filter(
      (row) => row.feature === "custom-session",
    );
    expect(customSessionRows).toHaveLength(3);
    for (const row of customSessionRows) {
      if (row.mode === "http" && customSessionCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("sessions");
        expect(row.cases, row.operation).toContain("compat/cases/sessions.test.ts");
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.11/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/JS|JavaScript/);
      }
    }
    const additionalFieldsRows = matrix.rows.filter(
      (row) => row.feature === "additional-fields",
    );
    expect(additionalFieldsRows).toHaveLength(1);
    for (const row of additionalFieldsRows) {
      expect(row.status, row.operation).toBe("withheld");
      expect(row.results, row.operation).toBe("not-run");
      expect(row.configs, row.operation).toEqual([]);
      expect(row.notes, row.operation).toMatch(/withheld/i);
      expect(row.notes, row.operation).toMatch(/JS|JavaScript/);
    }
    const additionalFieldsOptionRows = matrix.rows.filter(
      (row) =>
        row.feature === "core" &&
        row.mode === "option" &&
        additionalFieldsCoveredOperations.has(row.operation),
    );
    expect(additionalFieldsOptionRows).toHaveLength(2);
    for (const row of additionalFieldsOptionRows) {
      expect(row.status, row.operation).toBe("covered");
      expect(row.planGate, row.operation).toBe("04");
      expect(row.configs, row.operation).toContain("sessions");
      expect(row.cases, row.operation).toContain("compat/cases/sessions.test.ts");
      expect(row.results, row.operation).toBe("passed");
      expect(row.pairings, row.operation).toEqual(allPairings);
      expect(row.hosts, row.operation).toEqual(allHosts);
      expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.11/);
      expect(row.notes, row.operation).toMatch(/unaudited/i);
    }
    const captchaRows = matrix.rows.filter(
      (row) => row.feature === "captcha",
    );
    expect(captchaRows).toHaveLength(1);
    for (const row of captchaRows) {
      expect(row.status, row.operation).toBe("withheld");
      expect(row.mode, row.operation).toBe("plugin-export");
      expect(row.results, row.operation).toBe("not-run");
      expect(row.configs, row.operation).toEqual([]);
      expect(row.pairings, row.operation).toEqual([]);
      expect(row.hosts, row.operation).toEqual([]);
      expect(row.cases, row.operation).toEqual([]);
      expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.12/);
      expect(row.notes, row.operation).toMatch(/withheld/i);
      expect(row.notes, row.operation).toMatch(/JavaScript/i);
    }
    const haveIBeenPwnedRows = matrix.rows.filter(
      (row) => row.feature === "haveibeenpwned",
    );
    expect(haveIBeenPwnedRows).toHaveLength(2);
    for (const row of haveIBeenPwnedRows) {
      expect(row.status, row.operation).toBe("withheld");
      expect(row.mode, row.operation).toBe("plugin-export");
      expect(row.results, row.operation).toBe("not-run");
      expect(row.configs, row.operation).toEqual([]);
      expect(row.pairings, row.operation).toEqual([]);
      expect(row.hosts, row.operation).toEqual([]);
      expect(row.cases, row.operation).toEqual([]);
      expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.12/);
      expect(row.notes, row.operation).toMatch(/withheld/i);
      expect(row.notes, row.operation).toMatch(/JavaScript/i);
    }
    const usernameRows = matrix.rows.filter(
      (row) => row.feature === "username",
    );
    expect(usernameRows).toHaveLength(6);
    for (const row of usernameRows) {
      if (row.mode === "http" && usernameCoveredOperations.has(row.operation)) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("04");
        expect(row.configs, row.operation).toContain("username");
        expect(row.cases, row.operation).toContain(
          "compat/cases/accounts.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 04 Task 4.8/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
      }
    }
    const deviceAuthorizationRows = matrix.rows.filter(
      (row) => row.feature === "device-authorization",
    );
    expect(deviceAuthorizationRows).toHaveLength(9);
    for (const row of deviceAuthorizationRows) {
      if (
        row.mode === "http" &&
        deviceAuthorizationCoveredOperations.has(row.operation)
      ) {
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("05");
        expect(row.configs, row.operation).toContain("device_authorization");
        expect(row.cases, row.operation).toContain(
          "compat/cases/device_authorization.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.6/);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.pairings, row.operation).toEqual([]);
        expect(row.hosts, row.operation).toEqual([]);
        expect(row.cases, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.6/);
        expect(row.notes, row.operation).toMatch(/withheld/i);
        expect(row.notes, row.operation).toMatch(/JavaScript|JS/i);
      }
    }
    const oauthProviderRows = matrix.rows.filter(
      (row) => row.feature === "oauth-provider",
    );
    expect(oauthProviderRows.length).toBeGreaterThanOrEqual(30);
    let oauthProviderCoveredCount = 0;
    for (const row of oauthProviderRows) {
      const legacyCovered =
        (row.mode === "http" || row.mode === "library") &&
        oauthProviderCoveredOperations.has(row.operation);
      const tokenCovered =
        row.mode === "http" && oauthTokenCoveredOperations.has(row.operation);
      const resourceCovered =
        row.mode === "library" &&
        oauthResourceCoveredOperations.has(row.operation);
      if (legacyCovered || tokenCovered || resourceCovered) {
        oauthProviderCoveredCount += 1;
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("05");
        if (resourceCovered) {
          expect(row.configs, row.operation).toContain("oauth_resource");
          expect(row.cases, row.operation).toContain(
            "compat/cases/oauth_resource.test.ts",
          );
          expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.9/);
        } else {
          expect(row.configs, row.operation).toContain("oauth_provider");
        }
        if (tokenCovered) {
          expect(row.cases, row.operation).toContain(
            "compat/cases/oauth_token.test.ts",
          );
          expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.8/);
        } else if (!resourceCovered) {
          expect(row.cases, row.operation).toContain(
            "compat/cases/oauth_provider.test.ts",
          );
          expect(row.notes, row.operation).toMatch(/Plan 05 Task 5\.7/);
        }
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(/unaudited/i);
        expect(row.notes, row.operation).not.toMatch(/later Plan|later protocol|deferred to later/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.pairings, row.operation).toEqual([]);
        expect(row.hosts, row.operation).toEqual([]);
        expect(row.cases, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
      }
    }
    expect(oauthProviderCoveredCount).toBe(37);
    const ssoRows = matrix.rows.filter((row) => row.feature === "sso");
    let ssoCoveredCount = 0;
    for (const row of ssoRows) {
      const covered =
        row.mode === "http" && ssoCoveredOperations.has(row.operation);
      if (covered) {
        ssoCoveredCount += 1;
        expect(row.status, row.operation).toBe("covered");
        expect(row.planGate, row.operation).toBe("05");
        expect(row.configs, row.operation).toContain("sso");
        const samlRow = [
          "spMetadata",
          "acsEndpoint",
          "sloEndpoint",
          "initiateSLO",
        ].includes(row.operation);
        expect(row.cases, row.operation).toContain(
          samlRow ? "compat/cases/saml.test.ts" : "compat/cases/sso.test.ts",
        );
        expect(row.results, row.operation).toBe("passed");
        expect(row.pairings, row.operation).toEqual(allPairings);
        expect(row.hosts, row.operation).toEqual(allHosts);
        expect(row.notes, row.operation).toMatch(
          samlRow ? /Plan 05 Task 5\.12/ : /Plan 05 Task 5\.11/,
        );
        expect(row.notes, row.operation).toMatch(/unaudited/i);
      } else {
        expect(row.status, row.operation).toBe("withheld");
        expect(row.results, row.operation).toBe("not-run");
        expect(row.configs, row.operation).toEqual([]);
        expect(row.pairings, row.operation).toEqual([]);
        expect(row.hosts, row.operation).toEqual([]);
        expect(row.cases, row.operation).toEqual([]);
        expect(row.notes, row.operation).toMatch(/withheld/i);
      }
    }
    expect(ssoCoveredCount).toBe(16);
    const accessRows = matrix.rows.filter((row) => row.feature === "access");
    expect(accessRows).toHaveLength(2);
    expect(accessRows.every((row) => row.status === "withheld")).toBe(true);
  });

  it("inventories companion package subpath and client exports", async () => {
    const x = await getSharedInventory();
    const exports = x.rows.filter((row) => row.mode === "package-export");

    for (const [feature, operation] of [
      ["api-key", "apiKeyClient"],
      ["electron", "electronClient"],
      ["expo", "expoClient"],
      ["i18n", "i18nClient"],
      ["oauth-provider", "oauthProviderClient"],
      ["passkey", "passkeyClient"],
      ["sso", "ssoClient"],
      ["stripe", "stripeClient"],
    ] as const) {
      const row = exports.find(
        (candidate) =>
          candidate.feature === feature && candidate.operation === operation,
      );
      expect(row, `${feature}:${operation}`).toBeDefined();
      expect(row?.path).toBe("./client");
      expect(row?.activation).toContain("./client");
      expect(row?.source).toMatch(/\/client\.ts$/);
    }

    const subpaths = new Set(
      x.rows
        .filter((row) => row.mode === "package-subpath")
        .map((row) => `${row.feature}:${row.operation}`),
    );
    for (const subpath of [
      "api-key:./types",
      "cimd:./node",
      "oauth-provider:./resource-client",
      "electron:./storage",
      "i18n:./locales",
    ]) {
      expect(subpaths.has(subpath), subpath).toBe(true);
    }

    const apiKeyClient = exports.find(
      (row) => row.feature === "api-key" && row.operation === "apiKeyClient",
    );
    if (!apiKeyClient) throw new Error("apiKeyClient export missing");
    const missing = structuredClone(x);
    missing.rows = missing.rows.filter(
      (row) =>
        !(
          row.feature === "api-key" &&
          row.operation === "apiKeyClient" &&
          row.path === "./client"
        ),
    );
    expect(diffInventory(missing, x).join(" ")).toContain("apiKeyClient");
  });

  it("resolves helper and middleware public errors", async () => {
    const x = await getSharedInventory();
    const setPassword = x.rows.find(
      (row) => row.feature === "core" && row.operation === "setPassword",
    );
    expect(setPassword?.publicErrors).toEqual(
      expect.arrayContaining([
        "PASSWORD_ALREADY_SET",
        "PASSWORD_TOO_SHORT",
        "PASSWORD_TOO_LONG",
        "UNAUTHORIZED",
      ]),
    );

    const verifyApiKey = x.rows.find(
      (row) => row.feature === "api-key" && row.operation === "verifyApiKey",
    );
    expect(verifyApiKey?.publicErrors).toEqual(
      expect.arrayContaining([
        "INVALID_API_KEY",
        "KEY_NOT_FOUND",
        "KEY_DISABLED",
        "KEY_EXPIRED",
        "USAGE_EXCEEDED",
        "FAILED_TO_UPDATE_API_KEY",
        "RATE_LIMITED",
        "NO_DEFAULT_API_KEY_CONFIGURATION_FOUND",
      ]),
    );

    const listSessions = x.rows.find(
      (row) =>
        row.feature === "core" &&
        row.operation === "listSessions" &&
        row.method === "GET",
    );
    expect(listSessions?.publicErrors).toEqual(
      expect.arrayContaining(["SESSION_NOT_FRESH", "UNAUTHORIZED"]),
    );
  });

  it("walks imported option types and fails on unresolved type and export targets", async () => {
    const x = await getSharedInventory();
    const options = x.rows.filter((row) => row.mode === "option");
    const operations = new Set(options.map((row) => row.operation));
    for (const operation of [
      "options.secondaryStorage.get",
      "options.secondaryStorage.getAndDelete",
      "options.secondaryStorage.set",
      "options.secondaryStorage.delete",
      "options.logger.disabled",
      "options.logger.level",
    ]) {
      expect(operations.has(operation), operation).toBe(true);
    }

    const root = await mkdtemp(join("/tmp/opencode", "inventory-targets-"));
    try {
      await writeFile(join(root, "a.ts"), 'export * from "./missing";\n');
      await expect(collectExports(join(root, "a.ts"), root)).rejects.toThrow(
        /Unresolved export \* target \.\/missing.*a\.ts:1/,
      );

      await mkdir(join(root, "packages/core/src/types"), { recursive: true });
      await writeFile(
        join(root, "packages/core/src/types/init-options.ts"),
        "export type BetterAuthOptions = {\n  broken?: MissingType;\n};\n",
      );
      await expect(collectOptionRows(root)).rejects.toThrow(
        /Unresolved option type reference MissingType.*init-options\.ts:2/,
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("tracks checkpoint security tests and fails when a required test is absent", async () => {
    const x = await getSharedInventory();
    const sources = new Set(
      x.rows
        .filter((row) => row.mode === "security-test")
        .map((row) => row.source),
    );
    for (const required of [
      "packages/better-auth/src/cookies/cookies.test.ts",
      "packages/better-auth/src/crypto/password.test.ts",
      "packages/better-auth/src/crypto/secret-rotation.test.ts",
      "packages/better-auth/src/oauth2/state.test.ts",
      "packages/better-auth/src/api/routes/password.test.ts",
    ]) {
      expect(sources.has(required), required).toBe(true);
    }

    const root = await mkdtemp(join("/tmp/opencode", "inventory-security-"));
    try {
      await expect(collectSecurityTestRows(root)).rejects.toThrow(
        /Required checkpoint security test missing/,
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects a root that is not the pinned checkout", async () => {
    await expect(inventory("../../better-auth/packages")).rejects.toThrow(
      /Not a checkout root/,
    );
  });

  it("reports changed and added rows as well as removed rows", async () => {
    const x = await getSharedInventory();
    const changed = structuredClone(x);
    const target = changed.rows.find(
      (row) => row.operation === "getSession" && row.method === "GET",
    );
    if (!target) throw new Error("getSession GET row missing");
    target.activation = "changed-activation";

    const changedDiff = diffInventory(x, changed).join("\n");
    expect(changedDiff).toContain("getSession");
    expect(changedDiff).toContain("activation");

    const added = structuredClone(x);
    added.rows.push({
      ...target,
      operation: "extraOperation",
      mode: "extra",
      activation: "extra-activation",
    });
    expect(diffInventory(x, added).join(" ")).toContain("extraOperation");
  });
});
