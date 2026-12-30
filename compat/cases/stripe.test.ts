import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import {
  ensureBloodHosts,
  renderBloodHostConfig,
} from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import { migrateReference } from "../harness/peer.js";
import { ensureSchemaTool } from "../harness/probes.js";
import { runPair, scenario, type Pair, type Side } from "../harness/pair.js";
import { parseStripeConfig, withOrigin } from "../harness/profile.js";
import { record } from "../harness/trace.js";
import {
  buildStripeEvent,
  signStripeWebhook,
  startStripePeer,
  type StripePeer,
} from "../peers/stripe.js";
import {
  STRIPE_EFFECTS,
  STRIPE_ENV,
  stripeDisabledProfile,
  stripeMappedSchemaProfile,
  stripeNoSubscriptionProfile,
  stripeOrgNoAuthorizeProfile,
  stripeOrgProfile,
  stripeProfile,
  stripeRequireEmailVerificationProfile,
  stripeSerialSchemaProfile,
  stripeToleranceProfile,
} from "../profiles/stripe.js";

const STRIPE_API_KEY = "sk_test_synthetic_bloody_auth_key_01";
const STRIPE_WEBHOOK_SECRET = "whsec_synthetic_bloody_auth_secret_01";

let stripePeer: StripePeer | null = null;

beforeAll(async () => {
  stripePeer = await startStripePeer({ expectedApiKey: STRIPE_API_KEY });
  process.env[STRIPE_ENV.apiKey] = STRIPE_API_KEY;
  process.env[STRIPE_ENV.webhookSecret] = STRIPE_WEBHOOK_SECRET;
  process.env[STRIPE_ENV.apiBaseUrl] = stripePeer.url;
  process.env[STRIPE_ENV.trustRoots] = stripePeer.caPath;
});

afterAll(async () => {
  for (const key of Object.values(STRIPE_ENV)) {
    delete process.env[key];
  }
  await stripePeer?.close();
  await closeDatabaseFixture();
});

function requireStripePeer(): StripePeer {
  if (!stripePeer) throw new Error("stripe peer not started");
  return stripePeer;
}

function cookieHeaderFromResponse(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((header) => header.split(";")[0]?.trim() ?? "")
    .filter((pair) => pair.length > 0 && !pair.endsWith("="))
    .join("; ");
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  headers: Record<string, string> = {},
): Promise<Response> {
  return await side.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

async function signUpUser(
  side: Side,
  origin: string,
  prefix: string,
): Promise<{
  id: string;
  email: string;
  cookie: string;
  body: Record<string, unknown>;
}> {
  const email = `${prefix}-${randomBytes(4).toString("hex")}@example.test`;
  const res = await postJson(side, origin, "/sign-up/email", {
    email,
    password: "Password123!",
    name: `${prefix} user`,
  });
  expect(res.status).toBe(200);
  const cookie = cookieHeaderFromResponse(res);
  expect(cookie).not.toBe("");
  const body = (await res.json()) as Record<string, unknown>;
  const user = body.user as { id: string };
  return { id: user.id, email, cookie, body };
}

async function clearStandardTables(
  s: Pair,
  options: { subscription?: boolean; organization?: boolean } = {},
): Promise<void> {
  const tables: string[] = [
    '"public"."account"',
    '"public"."user"',
    '"public"."session"',
    '"public"."verification"',
  ];
  if (options.subscription !== false) {
    tables.unshift('"public"."subscription"');
  }
  if (options.organization) {
    tables.unshift(
      '"public"."invitation"',
      '"public"."member"',
      '"public"."organization"',
    );
  }
  await s.db.query(`TRUNCATE ${tables.join(", ")} CASCADE`);
}

async function sendSignedWebhook(
  side: Side,
  rawPayload: string,
  signature = signStripeWebhook(rawPayload, STRIPE_WEBHOOK_SECRET),
): Promise<Response> {
  return await side.request("/stripe/webhook", {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "application/json",
      "stripe-signature": signature,
    },
    body: rawPayload,
  });
}

// ---------------------------------------------------------------------------
// Required Task 6.2 Scenario: signed subscription event
// ---------------------------------------------------------------------------

scenario("signed subscription event", async (s) => {
  await clearStandardTables(s);
  const peer = requireStripePeer();
  peer.reset();

  const user = await signUpUser(s.a, s.profile.origin, "signed");

  // Upgrade on s.a
  const upgrade = await postJson(
    s.a,
    s.profile.origin,
    "/subscription/upgrade",
    {
      plan: "starter",
      successUrl: "/billing/success",
      cancelUrl: "/billing/cancel",
      disableRedirect: true,
    },
    { cookie: user.cookie },
  );
  expect(upgrade.status).toBe(200);
  const checkoutBody = (await upgrade.json()) as {
    id: string;
    url: string;
    redirect: boolean;
  };
  expect(checkoutBody.id).toMatch(/^cs_test_/);
  expect(checkoutBody.redirect).toBe(false);

  const checkoutSession = peer.getCheckoutSession(checkoutBody.id);
  expect(checkoutSession).toBeDefined();
  const eventObj = buildStripeEvent("checkout.session.completed", {
    ...checkoutSession,
  });
  const rawPayload = JSON.stringify(eventObj);
  const signature = signStripeWebhook(rawPayload, STRIPE_WEBHOOK_SECRET);

  // Submit the fixture's signed raw webhook to s.b
  const accepted = await sendSignedWebhook(s.b, rawPayload, signature);

  // Change whitespace in the JSON under the original signature and submit again
  const reformattedPayload = JSON.stringify(eventObj, null, 2);
  expect(reformattedPayload).not.toBe(rawPayload);
  const edited = await sendSignedWebhook(s.b, reformattedPayload, signature);

  expect([accepted.status, edited.status]).toEqual([200, 400]);

  const rows = await s.db.query<{
    id: string;
    plan: string;
    status: string;
    stripeSubscriptionId: string | null;
  }>(
    'SELECT "id", "plan", "status", "stripeSubscriptionId" FROM "public"."subscription"',
  );
  const subscriptionRows = rows.rows;
  expect(subscriptionRows).toHaveLength(1);
  expect(subscriptionRows[0]?.status).toBe("active");
  expect(subscriptionRows[0]?.plan).toBe("starter");

  expect((await s.a.get("/subscription/list")).ok).toBe(true);
  const listRes = await s.a.request("/subscription/list", {
    method: "GET",
    headers: { cookie: user.cookie },
  });
  expect(listRes.ok).toBe(true);
  const listBody = (await listRes.json()) as Array<{
    plan: string;
    status: string;
    priceId?: string;
    limits?: Record<string, unknown>;
  }>;
  expect(listBody).toHaveLength(1);
  expect(listBody[0]?.plan).toBe("starter");
  expect(listBody[0]?.status).toBe("active");
  expect(listBody[0]?.priceId).toBe("price_starter_monthly");
  expect(listBody[0]?.limits).toEqual({ projects: 5, storageGb: 10 });
});

// ---------------------------------------------------------------------------
// Comprehensive Stripe parity, security, org seats, schemas & probes
// ---------------------------------------------------------------------------

describe("stripe customers, subscriptions, webhooks, orgs and schemas", () => {
  it("auto-creates user Stripe customer on sign-up, protects stripeCustomerId input, and falls back from search to list", async () => {
    await runPair(stripeProfile, async (s) => {
      await clearStandardTables(s);
      const peer = requireStripePeer();
      peer.reset();

      // Client-supplied stripeCustomerId on sign-up MUST be rejected (server-owned)
      const planted = await postJson(s.a, s.profile.origin, "/sign-up/email", {
        email: `planted-${randomBytes(4).toString("hex")}@example.test`,
        password: "Password123!",
        name: "Planted",
        stripeCustomerId: "cus_planted_attacker",
      });
      expect(planted.status).toBe(400);
      const plantedBody = (await planted.json()) as { code?: string };
      expect(plantedBody.code).toBe("FIELD_NOT_ALLOWED");
      expect(peer.customers).toHaveLength(0);

      // Normal sign-up auto-creates customer and persists stripeCustomerId
      const user = await signUpUser(s.a, s.profile.origin, "autocus");
      const userRow = await s.db.query<{ stripeCustomerId: string | null }>(
        'SELECT "stripeCustomerId" FROM "public"."user" WHERE "id" = $1',
        [user.id],
      );
      const customerId = userRow.rows[0]?.stripeCustomerId;
      expect(customerId).toMatch(/^cus_/);

      // Session read from s.b exposes stripeCustomerId
      const sessionRes = await s.b.request("/get-session", {
        method: "GET",
        headers: { cookie: user.cookie },
      });
      expect(sessionRes.status).toBe(200);
      const sessionBody = (await sessionRes.json()) as {
        user: { stripeCustomerId?: string };
      };
      expect(sessionBody.user.stripeCustomerId).toBe(customerId!);

      // Upgrade reuses the already-created customer (no duplicate customers.create)
      const upgrade = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "STARTER", // case-insensitive plan lookup
          disableRedirect: true,
        },
        { cookie: user.cookie },
      );
      expect(upgrade.status).toBe(200);
      const createCalls = peer.requests.filter(
        (r) => r.method === "POST" && r.path === "/v1/customers",
      );
      expect(createCalls).toHaveLength(1);

      // Changing email via HTTP /change-email syncs the new email to Stripe customer
      const changedEmail = `changed-${randomBytes(4).toString("hex")}@example.test`;
      const changeEmailRes = await postJson(
        s.b,
        s.profile.origin,
        "/change-email",
        { newEmail: changedEmail },
        { cookie: user.cookie },
      );
      expect(changeEmailRes.status).toBe(200);
      const syncedCustomer = peer.customers.find((c) => c.id === customerId);
      expect(syncedCustomer?.email).toBe(changedEmail);

      // Search API fallback to customers.list when search fails
      peer.configure({ disableSearch: true });
      const user2 = await signUpUser(s.b, s.profile.origin, "fallback");
      const user2Row = await s.db.query<{ stripeCustomerId: string | null }>(
        'SELECT "stripeCustomerId" FROM "public"."user" WHERE "id" = $1',
        [user2.id],
      );
      expect(user2Row.rows[0]?.stripeCustomerId).toMatch(/^cus_/);
      expect(
        peer.requests.some((r) => r.method === "GET" && r.path === "/v1/customers"),
      ).toBe(true);
    });
  });

  it("exchanges all 6 subscription routes (upgrade, success, list, cancel, restore, billing-portal) across s.a and s.b", async () => {
    await runPair(stripeProfile, async (s) => {
      await clearStandardTables(s);
      const peer = requireStripePeer();
      peer.reset();

      const user = await signUpUser(s.a, s.profile.origin, "lifecycle");

      // 1. Upgrade to pro (with 14-day free trial) on s.a
      const upgrade = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "pro",
          annual: true,
          successUrl: "/done?cs={CHECKOUT_SESSION_ID}",
          cancelUrl: "/cancel",
          disableRedirect: true,
        },
        { cookie: user.cookie },
      );
      expect(upgrade.status).toBe(200);
      const cs = (await upgrade.json()) as {
        id: string;
        url: string;
        subscription: string;
      };
      expect(cs.id).toMatch(/^cs_test_/);

      // 2. GET /subscription/success on s.b activates subscription and substitutes {CHECKOUT_SESSION_ID}
      const successRes = await s.b.request(
        `/subscription/success?callbackURL=${encodeURIComponent("/done?cs={CHECKOUT_SESSION_ID}")}&checkoutSessionId=${encodeURIComponent(cs.id)}`,
        {
          method: "GET",
          headers: { cookie: user.cookie },
          redirect: "manual",
        },
      );
      expect(successRes.status).toBe(302);
      expect(successRes.headers.get("location")).toBe(
        `${s.profile.origin}/done?cs=${cs.id}`,
      );

      // Untrusted callbackURL on /subscription/success is rejected with 403
      const evilSuccess = await s.b.request(
        `/subscription/success?callbackURL=${encodeURIComponent("https://evil.example.test/steal")}&checkoutSessionId=${encodeURIComponent(cs.id)}`,
        {
          method: "GET",
          headers: { cookie: user.cookie },
          redirect: "manual",
        },
      );
      expect(evilSuccess.status).toBe(403);

      // 3. GET /subscription/list on s.a sees trialing annual pro subscription with annual priceId & trial dates
      const listRes = await s.a.request("/subscription/list", {
        method: "GET",
        headers: { cookie: user.cookie },
      });
      expect(listRes.status).toBe(200);
      const listed = (await listRes.json()) as Array<{
        id: string;
        plan: string;
        status: string;
        billingInterval: string;
        priceId: string;
        trialStart: string | null;
        trialEnd: string | null;
        stripeSubscriptionId: string;
      }>;
      expect(listed).toHaveLength(1);
      expect(listed[0]?.plan).toBe("pro");
      expect(listed[0]?.status).toBe("trialing");
      expect(listed[0]?.billingInterval).toBe("year");
      expect(listed[0]?.priceId).toBe("price_pro_annual");
      expect(listed[0]?.trialStart).toBeTruthy();
      expect(listed[0]?.trialEnd).toBeTruthy();

      const stripeSubId = listed[0]!.stripeSubscriptionId;
      // Transition trial -> active via customer.subscription.updated webhook on s.b
      const stripeSub = peer.getSubscription(stripeSubId)!;
      stripeSub.status = "active";
      const activeEvt = buildStripeEvent("customer.subscription.updated", {
        ...stripeSub,
      });
      const activeWh = await sendSignedWebhook(s.b, JSON.stringify(activeEvt));
      expect(activeWh.status).toBe(200);

      // Re-upgrading to the exact same active plan/price returns 400 ALREADY_SUBSCRIBED_PLAN
      const dupUpgrade = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        { plan: "pro", annual: true, disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(dupUpgrade.status).toBe(400);
      expect(((await dupUpgrade.json()) as { code?: string }).code).toBe(
        "ALREADY_SUBSCRIBED_PLAN",
      );

      // Unknown plan returns 400 SUBSCRIPTION_PLAN_NOT_FOUND
      const unknownPlan = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        { plan: "nonexistent", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(unknownPlan.status).toBe(400);
      expect(((await unknownPlan.json()) as { code?: string }).code).toBe(
        "SUBSCRIPTION_PLAN_NOT_FOUND",
      );

      // 4. POST /subscription/billing-portal on s.b returns portal session URL
      const portal = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/billing-portal",
        { returnUrl: "/account", locale: "en", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(portal.status).toBe(200);
      const portalBody = (await portal.json()) as {
        url: string;
        redirect: boolean;
      };
      expect(portalBody.url).toContain("/billing-portal/bps_");
      expect(portalBody.redirect).toBe(false);

      // 5. POST /subscription/cancel ownership check: another user cannot cancel user's subscription
      const otherUser = await signUpUser(s.b, s.profile.origin, "other-cancel");
      peer.clearRequests();
      const stealCancel = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/cancel",
        {
          subscriptionId: stripeSubId,
          returnUrl: "/account",
          disableRedirect: true,
        },
        { cookie: otherUser.cookie },
      );
      expect(stealCancel.status).toBe(400);
      expect(((await stealCancel.json()) as { code?: string }).code).toBe(
        "SUBSCRIPTION_NOT_FOUND",
      );
      expect(peer.requests).toHaveLength(0);

      // POST /subscription/cancel on s.a returns cancel billing portal URL
      const cancel = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/cancel",
        { returnUrl: "/account", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(cancel.status).toBe(200);
      const cancelBody = (await cancel.json()) as {
        url: string;
        redirect: boolean;
      };
      expect(cancelBody.url).toContain("/billing-portal/bps_");

      // Restore BEFORE pending cancel MUST fail 400 SUBSCRIPTION_NOT_PENDING_CHANGE
      const restoreEarly = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/restore",
        {},
        { cookie: user.cookie },
      );
      expect(restoreEarly.status).toBe(400);
      expect(((await restoreEarly.json()) as { code?: string }).code).toBe(
        "SUBSCRIPTION_NOT_PENDING_CHANGE",
      );

      // Simulate Stripe setting cancel_at_period_end via webhook on s.a
      stripeSub.cancel_at_period_end = true;
      stripeSub.canceled_at = Math.floor(Date.now() / 1000);
      const cancelEvt = buildStripeEvent("customer.subscription.updated", {
        ...stripeSub,
      });
      expect((await sendSignedWebhook(s.a, JSON.stringify(cancelEvt))).status).toBe(
        200,
      );

      // 6. POST /subscription/restore on s.b clears pending cancellation on Stripe & DB
      const restore = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/restore",
        {},
        { cookie: user.cookie },
      );
      expect(restore.status).toBe(200);
      const restoredStripeSub = (await restore.json()) as {
        id: string;
        cancel_at_period_end: boolean;
      };
      expect(restoredStripeSub.id).toBe(stripeSubId);
      expect(restoredStripeSub.cancel_at_period_end).toBe(false);

      const afterRestoreList = await s.a.request("/subscription/list", {
        method: "GET",
        headers: { cookie: user.cookie },
      });
      expect(afterRestoreList.status).toBe(200);
      const afterRestoreRows = (await afterRestoreList.json()) as Array<{
        cancelAtPeriodEnd: boolean;
      }>;
      expect(afterRestoreRows[0]?.cancelAtPeriodEnd).toBe(false);

      // Restore clearing explicit cancel_at timestamp (in addition to cancel_at_period_end)
      stripeSub.cancel_at = Math.floor(Date.now() / 1000) + 86_400;
      stripeSub.canceled_at = Math.floor(Date.now() / 1000);
      const cancelAtEvt = buildStripeEvent("customer.subscription.updated", {
        ...stripeSub,
      });
      expect(
        (await sendSignedWebhook(s.b, JSON.stringify(cancelAtEvt))).status,
      ).toBe(200);
      const restoreCancelAt = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/restore",
        {},
        { cookie: user.cookie },
      );
      expect(restoreCancelAt.status).toBe(200);
      const restoredCancelAtBody = (await restoreCancelAt.json()) as {
        cancel_at: number | null;
      };
      expect(restoredCancelAtBody.cancel_at).toBeNull();
      expect(peer.getSubscription(stripeSubId)?.cancel_at).toBeNull();
      const dbAfterCancelAtRestore = await s.db.query<{ cancelAt: Date | null }>(
        'SELECT "cancelAt" FROM "public"."subscription" WHERE "stripeSubscriptionId" = $1',
        [stripeSubId],
      );
      expect(dbAfterCancelAtRestore.rows[0]?.cancelAt).toBeNull();

      // Scheduled upgrade at period end + restore releasing the schedule
      const scheduled = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "starter",
          scheduleAtPeriodEnd: true,
          returnUrl: "/billing",
          disableRedirect: true,
        },
        { cookie: user.cookie },
      );
      expect(scheduled.status).toBe(200);
      expect(peer.schedules).toHaveLength(1);
      const restoreSched = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/restore",
        {},
        { cookie: user.cookie },
      );
      expect(restoreSched.status).toBe(200);
      expect(peer.schedules[0]?.status).toBe("released");

      // Immediate plan change via billing portal confirm flow
      const immediateChange = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "starter",
          returnUrl: "/billing",
          disableRedirect: true,
        },
        { cookie: user.cookie },
      );
      expect(immediateChange.status).toBe(200);
      const immediateBody = (await immediateChange.json()) as { url: string };
      expect(immediateBody.url).toContain("/billing-portal/bps_");

      // Stale/canceled Stripe subscription cleanup during POST /subscription/cancel
      stripeSub.status = "canceled";
      const staleCancel = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/cancel",
        { returnUrl: "/account", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(staleCancel.status).toBe(400);
      expect(((await staleCancel.json()) as { code?: string }).code).toBe(
        "SUBSCRIPTION_NOT_FOUND",
      );
      const staleRows = await s.db.query(
        'SELECT "id" FROM "public"."subscription" WHERE "stripeSubscriptionId" = $1',
        [stripeSubId],
      );
      expect(staleRows.rows).toHaveLength(0);
    });
  });

  it("enforces organization authorization, seat syncing, name syncing, and active-subscription deletion guard", async () => {
    await runPair(stripeOrgProfile, async (s) => {
      await clearStandardTables(s, { organization: true });
      const peer = requireStripePeer();
      peer.reset();

      const owner = await signUpUser(s.a, s.profile.origin, "org-owner");
      const memberUser = await signUpUser(s.a, s.profile.origin, "org-member");
      const outsider = await signUpUser(s.b, s.profile.origin, "org-outsider");

      // Create organization as owner on s.a
      const orgSlug = `acme-${randomBytes(4).toString("hex")}`;
      const orgRes = await postJson(
        s.a,
        s.profile.origin,
        "/organization/create",
        { name: "Acme Billing", slug: orgSlug },
        { cookie: owner.cookie },
      );
      expect(orgRes.status).toBe(200);
      const org = (await orgRes.json()) as { id: string; name: string };

      // Add regular member via invitation flow (owner invites -> member accepts)
      const invRes = await postJson(
        s.a,
        s.profile.origin,
        "/organization/invite-member",
        { organizationId: org.id, email: memberUser.email, role: "member" },
        { cookie: owner.cookie },
      );
      expect(invRes.status).toBe(200);
      const inv = (await invRes.json()) as { id: string };
      const acceptRes = await postJson(
        s.b,
        s.profile.origin,
        "/organization/accept-invitation",
        { invitationId: inv.id },
        { cookie: memberUser.cookie },
      );
      expect(acceptRes.status).toBe(200);

      // Unauthorized tenant member ("member" role) AND outsider MUST be denied (401)
      // with ZERO DB writes and ZERO Stripe mutations across all org actions!
      peer.clearRequests();
      for (const actor of [memberUser, outsider]) {
        const denyUpgrade = await postJson(
          s.b,
          s.profile.origin,
          "/subscription/upgrade",
          {
            plan: "team",
            customerType: "organization",
            referenceId: org.id,
            disableRedirect: true,
          },
          { cookie: actor.cookie },
        );
        expect(denyUpgrade.status).toBe(401);

        const denyList = await s.a.request(
          `/subscription/list?customerType=organization&referenceId=${encodeURIComponent(org.id)}`,
          { method: "GET", headers: { cookie: actor.cookie } },
        );
        expect(denyList.status).toBe(401);

        const denyPortal = await postJson(
          s.a,
          s.profile.origin,
          "/subscription/billing-portal",
          {
            customerType: "organization",
            referenceId: org.id,
            returnUrl: "/",
            disableRedirect: true,
          },
          { cookie: actor.cookie },
        );
        expect(denyPortal.status).toBe(401);

        const denyCancel = await postJson(
          s.b,
          s.profile.origin,
          "/subscription/cancel",
          {
            customerType: "organization",
            referenceId: org.id,
            returnUrl: "/",
            disableRedirect: true,
          },
          { cookie: actor.cookie },
        );
        expect(denyCancel.status).toBe(401);

        const denyRestore = await postJson(
          s.a,
          s.profile.origin,
          "/subscription/restore",
          { customerType: "organization", referenceId: org.id },
          { cookie: actor.cookie },
        );
        expect(denyRestore.status).toBe(401);
      }
      expect(peer.requests).toHaveLength(0);
      const zeroSubs = await s.db.query(
        'SELECT "id" FROM "public"."subscription"',
      );
      expect(zeroSubs.rows).toHaveLength(0);

      // Owner upgrades org to seat-based "team" plan (2 members -> seats = 2)
      const orgUpgrade = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "team",
          customerType: "organization",
          referenceId: org.id,
          disableRedirect: true,
        },
        { cookie: owner.cookie },
      );
      expect(orgUpgrade.status).toBe(200);
      const orgCs = (await orgUpgrade.json()) as { id: string };
      const csObj = peer.getCheckoutSession(orgCs.id)!;

      // Org stripeCustomerId persisted in DB
      const orgRow = await s.db.query<{ stripeCustomerId: string | null }>(
        'SELECT "stripeCustomerId" FROM "public"."organization" WHERE "id" = $1',
        [org.id],
      );
      const orgCustomerId = orgRow.rows[0]?.stripeCustomerId;
      expect(orgCustomerId).toMatch(/^cus_/);

      // Complete checkout via signed webhook on s.b
      const completeEvt = buildStripeEvent("checkout.session.completed", {
        ...csObj,
      });
      expect(
        (await sendSignedWebhook(s.b, JSON.stringify(completeEvt))).status,
      ).toBe(200);

      const orgSubList = await s.a.request(
        `/subscription/list?customerType=organization&referenceId=${encodeURIComponent(org.id)}`,
        { method: "GET", headers: { cookie: owner.cookie } },
      );
      expect(orgSubList.status).toBe(200);
      const orgSubs = (await orgSubList.json()) as Array<{
        plan: string;
        seats: number;
        stripeSubscriptionId: string;
      }>;
      expect(orgSubs).toHaveLength(1);
      expect(orgSubs[0]?.plan).toBe("team");
      expect(orgSubs[0]?.seats).toBe(2);

      // Org name update syncs to Stripe customer
      const updOrg = await postJson(
        s.b,
        s.profile.origin,
        "/organization/update",
        { organizationId: org.id, data: { name: "Acme Billing Renamed" } },
        { cookie: owner.cookie },
      );
      expect(updOrg.status).toBe(200);
      const updatedCustomer = peer.customers.find(
        (c) => c.id === orgCustomerId,
      );
      expect(updatedCustomer?.name).toBe("Acme Billing Renamed");

      // Adding a 3rd member auto-syncs seat quantity to 3 in Stripe & DB
      const member3 = await signUpUser(s.a, s.profile.origin, "org-member3");
      const inv3 = await postJson(
        s.a,
        s.profile.origin,
        "/organization/invite-member",
        { organizationId: org.id, email: member3.email, role: "member" },
        { cookie: owner.cookie },
      );
      expect(inv3.status).toBe(200);
      const inv3Body = (await inv3.json()) as { id: string };
      expect(
        (
          await postJson(
            s.b,
            s.profile.origin,
            "/organization/accept-invitation",
            { invitationId: inv3Body.id },
            { cookie: member3.cookie },
          )
        ).status,
      ).toBe(200);

      const stripeTeamSub = peer.getSubscription(
        orgSubs[0]!.stripeSubscriptionId,
      )!;
      const seatItemAfterAdd = stripeTeamSub.items.data.find(
        (i) => i.price.id === "price_team_seat",
      );
      expect(seatItemAfterAdd?.quantity).toBe(3);

      // Removing a member syncs seat quantity back to 2
      const remRes = await postJson(
        s.a,
        s.profile.origin,
        "/organization/remove-member",
        { organizationId: org.id, memberIdOrEmail: member3.email },
        { cookie: owner.cookie },
      );
      expect(remRes.status).toBe(200);
      expect(
        stripeTeamSub.items.data.find((i) => i.price.id === "price_team_seat")
          ?.quantity,
      ).toBe(2);

      // Authorized owner organization billing portal returns 200 URL
      const orgPortal = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/billing-portal",
        {
          customerType: "organization",
          referenceId: org.id,
          returnUrl: "/org-billing",
          disableRedirect: true,
        },
        { cookie: owner.cookie },
      );
      expect(orgPortal.status).toBe(200);
      const orgPortalBody = (await orgPortal.json()) as {
        url: string;
        redirect: boolean;
      };
      expect(orgPortalBody.url).toContain("/billing-portal/bps_");
      expect(orgPortalBody.redirect).toBe(false);

      // Invite an admin member (admin has no organization:delete permission)
      const adminUser = await signUpUser(s.a, s.profile.origin, "org-admin");
      const invAdmin = await postJson(
        s.a,
        s.profile.origin,
        "/organization/invite-member",
        { organizationId: org.id, email: adminUser.email, role: "admin" },
        { cookie: owner.cookie },
      );
      expect(invAdmin.status).toBe(200);
      const invAdminBody = (await invAdmin.json()) as { id: string };
      expect(
        (
          await postJson(
            s.b,
            s.profile.origin,
            "/organization/accept-invitation",
            { invitationId: invAdminBody.id },
            { cookie: adminUser.cookie },
          )
        ).status,
      ).toBe(200);
      // Now org has 3 members (owner, memberUser, adminUser)
      expect(
        stripeTeamSub.items.data.find((i) => i.price.id === "price_team_seat")
          ?.quantity,
      ).toBe(3);

      // Scheduled seat-plan + lineItems upgrade (team -> enterprise):
      // base qty=1, seat qty=3 (memberCount), shared addon kept, old addon removed, new addon added
      const schedOrgUpgrade = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "enterprise",
          customerType: "organization",
          referenceId: org.id,
          scheduleAtPeriodEnd: true,
          returnUrl: "/org-billing",
          disableRedirect: true,
        },
        { cookie: owner.cookie },
      );
      expect(schedOrgUpgrade.status).toBe(200);
      expect(peer.schedules).toHaveLength(1);
      const phase1Items = peer.schedules[0]?.phases[1]?.items ?? [];
      expect(phase1Items.find((i) => i.price === "price_enterprise_base")?.quantity).toBe(1);
      expect(phase1Items.find((i) => i.price === "price_enterprise_seat")?.quantity).toBe(3);
      expect(phase1Items.some((i) => i.price === "price_shared_addon")).toBe(true);
      expect(phase1Items.some((i) => i.price === "price_ent_addon_b")).toBe(true);
      expect(phase1Items.some((i) => i.price === "price_team_addon_a")).toBe(false);

      // Immediate multi-item upgrade (releases schedule & applies seat + lineItemDelta directly)
      const immOrgUpgrade = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "enterprise",
          customerType: "organization",
          referenceId: org.id,
          returnUrl: "/org-billing",
          disableRedirect: true,
        },
        { cookie: owner.cookie },
      );
      expect(immOrgUpgrade.status).toBe(200);
      const updatedItems = stripeTeamSub.items.data;
      expect(updatedItems.find((i) => i.price.id === "price_enterprise_base")?.quantity).toBe(1);
      expect(updatedItems.find((i) => i.price.id === "price_enterprise_seat")?.quantity).toBe(3);
      expect(updatedItems.some((i) => i.price.id === "price_shared_addon")).toBe(true);
      expect(updatedItems.some((i) => i.price.id === "price_ent_addon_b")).toBe(true);
      expect(updatedItems.some((i) => i.price.id === "price_team_addon_a")).toBe(false);

      // Unauthorized admin attempting /organization/delete gets 403 WITHOUT calling Stripe
      peer.clearRequests();
      const adminDel = await postJson(
        s.b,
        s.profile.origin,
        "/organization/delete",
        { organizationId: org.id },
        { cookie: adminUser.cookie },
      );
      expect(adminDel.status).toBe(403);
      expect(((await adminDel.json()) as { code?: string }).code).toBe(
        "YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION",
      );
      expect(peer.requests).toHaveLength(0);

      // Stripe API failure during authorized owner delete guard maps to 500
      peer.setFault({
        method: "GET",
        pathExact: "/v1/subscriptions",
        status: 500,
        code: "api_error",
        message: "Stripe list failed",
        once: true,
      });
      const faultDel = await postJson(
        s.a,
        s.profile.origin,
        "/organization/delete",
        { organizationId: org.id },
        { cookie: owner.cookie },
      );
      expect(faultDel.status).toBe(500);

      // Organization deletion MUST be blocked while Stripe subscription is active
      const blockedDel = await postJson(
        s.b,
        s.profile.origin,
        "/organization/delete",
        { organizationId: org.id },
        { cookie: owner.cookie },
      );
      expect(blockedDel.status).toBe(400);
      expect(((await blockedDel.json()) as { code?: string }).code).toBe(
        "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
      );

      // After subscription is canceled, organization deletion succeeds
      stripeTeamSub.status = "canceled";
      const delEvt = buildStripeEvent("customer.subscription.deleted", {
        ...stripeTeamSub,
      });
      expect((await sendSignedWebhook(s.a, JSON.stringify(delEvt))).status).toBe(
        200,
      );
      const okDel = await postJson(
        s.b,
        s.profile.origin,
        "/organization/delete",
        { organizationId: org.id },
        { cookie: owner.cookie },
      );
      expect(okDel.status).toBe(200);
    });
  });

  it("handles webhook security negatives, tolerance expiry, key rotation, duplicates, out-of-order events, and Stripe API faults", async () => {
    await runPair(stripeToleranceProfile, async (s) => {
      await clearStandardTables(s);
      const peer = requireStripePeer();
      peer.reset();

      const user = await signUpUser(s.a, s.profile.origin, "webhooks");
      const userRow = await s.db.query<{ stripeCustomerId: string | null }>(
        'SELECT "stripeCustomerId" FROM "public"."user" WHERE "id" = $1',
        [user.id],
      );
      const customerId = userRow.rows[0]!.stripeCustomerId!;

      // Missing signature -> 400 STRIPE_SIGNATURE_NOT_FOUND
      const noSig = await s.a.request("/stripe/webhook", {
        method: "POST",
        credentials: "omit",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ id: "evt_nosig", type: "ping" }),
      });
      expect(noSig.status).toBe(400);
      expect(((await noSig.json()) as { code?: string }).code).toBe(
        "STRIPE_SIGNATURE_NOT_FOUND",
      );

      // Malformed Stripe-Signature headers & negative timestamps -> 400 FAILED_TO_CONSTRUCT_STRIPE_EVENT
      const malformedRaw = JSON.stringify(buildStripeEvent("invoice.paid", { id: "in_bad" }));
      for (const badHeader of [
        "foo=bar",
        `v1=${"a".repeat(64)}`,
        `t=abc,v1=${"a".repeat(64)}`,
        "t=1700000000",
        `t=-1,v1=${"a".repeat(64)}`,
      ]) {
        const res = await sendSignedWebhook(s.a, malformedRaw, badHeader);
        expect(res.status, badHeader).toBe(400);
        expect(((await res.json()) as { code?: string }).code, badHeader).toBe(
          "FAILED_TO_CONSTRUCT_STRIPE_EVENT",
        );
      }

      // Expired timestamp (beyond 60s tolerance) -> 400 FAILED_TO_CONSTRUCT_STRIPE_EVENT
      const oldEvent = buildStripeEvent("invoice.paid", { id: "in_old" });
      const oldRaw = JSON.stringify(oldEvent);
      const oldSig = signStripeWebhook(oldRaw, STRIPE_WEBHOOK_SECRET, {
        timestamp: Math.floor(Date.now() / 1000) - 120,
      });
      const expired = await sendSignedWebhook(s.b, oldRaw, oldSig);
      expect(expired.status).toBe(400);
      expect(((await expired.json()) as { code?: string }).code).toBe(
        "FAILED_TO_CONSTRUCT_STRIPE_EVENT",
      );

      // Valid signature over malformed JSON -> 400 FAILED_TO_CONSTRUCT_STRIPE_EVENT
      const badJsonRaw = "{malformed-json";
      const badJsonRes = await sendSignedWebhook(s.a, badJsonRaw);
      expect(badJsonRes.status).toBe(400);
      expect(((await badJsonRes.json()) as { code?: string }).code).toBe(
        "FAILED_TO_CONSTRUCT_STRIPE_EVENT",
      );

      // Multiple v1 signatures (rotated secret: 1st invalid, 2nd valid) + unknown event -> 200
      const unknownEvent = buildStripeEvent("invoice.paid", { id: "in_1" });
      const unknownRaw = JSON.stringify(unknownEvent);
      const rotatedSig = signStripeWebhook(unknownRaw, STRIPE_WEBHOOK_SECRET, {
        extraV1: ["0".repeat(64)],
      });
      const unknownRes = await sendSignedWebhook(s.b, unknownRaw, rotatedSig);
      expect(unknownRes.status).toBe(200);
      expect(await unknownRes.json()).toEqual({ success: true });

      // Dashboard-created subscription via customer.subscription.created (duplicate delivery is idempotent)
      const dashSub = peer.upsertSubscription({
        customer: customerId,
        priceId: "price_starter_monthly",
        status: "active",
      });
      const createdRaw = JSON.stringify(
        buildStripeEvent("customer.subscription.created", { ...dashSub }),
      );
      expect((await sendSignedWebhook(s.a, createdRaw)).status).toBe(200);
      expect((await sendSignedWebhook(s.b, createdRaw)).status).toBe(200);
      const rowsAfterDup = await s.db.query(
        'SELECT "id", "status" FROM "public"."subscription"',
      );
      expect(rowsAfterDup.rows).toHaveLength(1);

      // Out-of-order delete for unknown subscription -> 200, no extra rows, existing row untouched
      const unknownDelRaw = JSON.stringify(
        buildStripeEvent("customer.subscription.deleted", {
          ...dashSub,
          id: "sub_unknown_out_of_order",
          status: "canceled",
        }),
      );
      expect((await sendSignedWebhook(s.b, unknownDelRaw)).status).toBe(200);
      const rowsAfterUnknownDel = await s.db.query<{ status: string }>(
        'SELECT "status" FROM "public"."subscription"',
      );
      expect(rowsAfterUnknownDel.rows).toHaveLength(1);
      expect(rowsAfterUnknownDel.rows[0]?.status).toBe("active");

      // Delete existing subscription -> marks canceled
      const realDelRaw = JSON.stringify(
        buildStripeEvent("customer.subscription.deleted", {
          ...dashSub,
          status: "canceled",
          ended_at: Math.floor(Date.now() / 1000),
        }),
      );
      expect((await sendSignedWebhook(s.a, realDelRaw)).status).toBe(200);
      const rowsAfterRealDel = await s.db.query<{ status: string }>(
        'SELECT "status" FROM "public"."subscription"',
      );
      expect(rowsAfterRealDel.rows[0]?.status).toBe("canceled");

      // Stripe billing portal API fault returns 500 UNABLE_TO_CREATE_BILLING_PORTAL
      peer.setFault({
        method: "POST",
        pathExact: "/v1/billing_portal/sessions",
        status: 500,
        code: "api_error",
        message: "Simulated Stripe outage",
        once: true,
      });
      const portalFault = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/billing-portal",
        { returnUrl: "/", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(portalFault.status).toBe(500);
      expect(((await portalFault.json()) as { code?: string }).code).toBe(
        "UNABLE_TO_CREATE_BILLING_PORTAL",
      );
    });
  });

  it("enforces email verification, authorizeReference requirements, and disabled sibling absence", async () => {
    // 1. requireEmailVerification blocks unverified user
    await runPair(stripeRequireEmailVerificationProfile, async (s) => {
      await clearStandardTables(s);
      const peer = requireStripePeer();
      peer.reset();

      const user = await signUpUser(s.a, s.profile.origin, "unverified");
      const res = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        { plan: "starter", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(res.status).toBe(400);
      expect(((await res.json()) as { code?: string }).code).toBe(
        "EMAIL_VERIFICATION_REQUIRED",
      );

      // Explicit other referenceId without authorizeReference -> 400 REFERENCE_ID_NOT_ALLOWED
      const otherRef = await postJson(
        s.b,
        s.profile.origin,
        "/subscription/upgrade",
        { plan: "starter", referenceId: "other-user-id", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(otherRef.status).toBe(400);
      expect(((await otherRef.json()) as { code?: string }).code).toBe(
        "REFERENCE_ID_NOT_ALLOWED",
      );

      // Organization customerType when organization not enabled -> 400 ORGANIZATION_SUBSCRIPTION_NOT_ENABLED
      const orgDisabled = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "starter",
          customerType: "organization",
          referenceId: "org_1",
          disableRedirect: true,
        },
        { cookie: user.cookie },
      );
      expect(orgDisabled.status).toBe(400);
      expect(((await orgDisabled.json()) as { code?: string }).code).toBe(
        "ORGANIZATION_SUBSCRIPTION_NOT_ENABLED",
      );
    });

    // 2. Org enabled with authorizeReferenceMode: "none" -> 400 AUTHORIZE_REFERENCE_REQUIRED
    await runPair(stripeOrgNoAuthorizeProfile, async (s) => {
      await clearStandardTables(s, { organization: true });
      const user = await signUpUser(s.a, s.profile.origin, "noauthz");
      const res = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        {
          plan: "starter",
          customerType: "organization",
          referenceId: "org_any",
          disableRedirect: true,
        },
        { cookie: user.cookie },
      );
      expect(res.status).toBe(400);
      expect(((await res.json()) as { code?: string }).code).toBe(
        "AUTHORIZE_REFERENCE_REQUIRED",
      );
    });

    // 3. Stripe enabled with subscription.enabled = false: webhook works, 6 subscription routes 404, no subscription table
    await runPair(stripeNoSubscriptionProfile, async (s) => {
      await clearStandardTables(s, { subscription: false });
      const peer = requireStripePeer();
      peer.reset();

      const tableCheck = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'subscription'",
      );
      expect(tableCheck.rows).toHaveLength(0);

      const userColCheck = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user' AND column_name = 'stripeCustomerId'",
      );
      expect(userColCheck.rows).toHaveLength(1);

      const ev = JSON.stringify(buildStripeEvent("customer.created", { id: "cus_1" }));
      expect((await sendSignedWebhook(s.a, ev)).status).toBe(200);
      expect((await sendSignedWebhook(s.b, ev)).status).toBe(200);

      for (const [method, path] of [
        ["POST", "/subscription/upgrade"],
        ["POST", "/subscription/cancel"],
        ["POST", "/subscription/restore"],
        ["GET", "/subscription/list"],
        ["GET", "/subscription/success"],
        ["POST", "/subscription/billing-portal"],
      ] as const) {
        const res = await s.b.request(path, {
          method,
          ...(method === "POST"
            ? {
                headers: {
                  "content-type": "application/json",
                  origin: s.profile.origin,
                },
                body: "{}",
              }
            : {}),
        });
        expect(res.status).toBe(404);
      }
    });

    // 4. Stripe completely disabled: all 7 routes 404, no subscription table, no stripeCustomerId column
    await runPair(stripeDisabledProfile, async (s) => {
      await clearStandardTables(s, { subscription: false });
      const tableCheck = await s.db.query(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'subscription'",
      );
      expect(tableCheck.rows).toHaveLength(0);
      const userColCheck = await s.db.query(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user' AND column_name = 'stripeCustomerId'",
      );
      expect(userColCheck.rows).toHaveLength(0);
      const wh = await sendSignedWebhook(s.a, "{}");
      expect(wh.status).toBe(404);
      const up = await postJson(s.b, s.profile.origin, "/subscription/upgrade", {
        plan: "starter",
      });
      expect(up.status).toBe(404);
    });
  });

  it("works with mapped UUID and serial schemas across backends", async () => {
    // 1. Mapped UUID schema (`billing_subscriptions`, custom columns, `stripe_customer_ref` on user)
    await runPair(stripeMappedSchemaProfile, async (s) => {
      const peer = requireStripePeer();
      peer.reset();

      const user = await signUpUser(s.a, s.profile.origin, "mapped");
      const upgrade = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        { plan: "starter", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(upgrade.status).toBe(200);
      const cs = (await upgrade.json()) as { id: string };
      const csObj = peer.getCheckoutSession(cs.id)!;
      const ev = JSON.stringify(
        buildStripeEvent("checkout.session.completed", { ...csObj }),
      );
      expect((await sendSignedWebhook(s.b, ev)).status).toBe(200);

      const listRes = await s.a.request("/subscription/list", {
        method: "GET",
        headers: { cookie: user.cookie },
      });
      expect(listRes.status).toBe(200);
      const subs = (await listRes.json()) as Array<{
        plan: string;
        status: string;
      }>;
      expect(subs).toHaveLength(1);
      expect(subs[0]?.plan).toBe("starter");
      expect(subs[0]?.status).toBe("active");
    });

    // 2. Serial integer ID schema
    await runPair(stripeSerialSchemaProfile, async (s) => {
      await clearStandardTables(s);
      const peer = requireStripePeer();
      peer.reset();

      const user = await signUpUser(s.a, s.profile.origin, "serial");
      expect(user.id).toMatch(/^\d+$/);
      const upgrade = await postJson(
        s.a,
        s.profile.origin,
        "/subscription/upgrade",
        { plan: "starter", disableRedirect: true },
        { cookie: user.cookie },
      );
      expect(upgrade.status).toBe(200);
      const cs = (await upgrade.json()) as { id: string };
      const csObj = peer.getCheckoutSession(cs.id)!;
      const ev = JSON.stringify(
        buildStripeEvent("checkout.session.completed", { ...csObj }),
      );
      expect((await sendSignedWebhook(s.b, ev)).status).toBe(200);

      const listRes = await s.b.request("/subscription/list", {
        method: "GET",
        headers: { cookie: user.cookie },
      });
      expect(listRes.status).toBe(200);
      const subs = (await listRes.json()) as Array<{
        id: string;
        plan: string;
        status: string;
      }>;
      expect(subs).toHaveLength(1);
      expect(String(subs[0]?.id)).toMatch(/^\d+$/);
      expect(subs[0]?.status).toBe("active");
    });
  });

  it("exercises typed facades, direct probes, and hook effects across all 7 pairings", async () => {
    await runPair(stripeProfile, async (s) => {
      await clearStandardTables(s);
      const peer = requireStripePeer();
      peer.reset();

      const user = await signUpUser(s.a, s.profile.origin, "facade");

      // Upgrade via typed facade on s.a
      const upFacade = (await s.a.direct("stripe.facade.upgradeSubscription", {
        headers: { cookie: user.cookie, origin: s.profile.origin },
        body: { plan: "starter", disableRedirect: true },
      })) as { ok: boolean; status: number; value?: { id?: string } };
      expect(upFacade.ok).toBe(true);
      expect(upFacade.status).toBe(200);
      const csId = upFacade.value?.id ?? "";
      expect(csId).toMatch(/^cs_test_/);

      // Webhook via typed facade on s.b
      const csObj = peer.getCheckoutSession(csId)!;
      const rawEv = JSON.stringify(
        buildStripeEvent("checkout.session.completed", { ...csObj }),
      );
      const sig = signStripeWebhook(rawEv, STRIPE_WEBHOOK_SECRET);
      const whFacade = (await s.b.direct("stripe.facade.stripeWebhook", {
        rawBody: rawEv,
        signature: sig,
      })) as { ok: boolean; status: number; value?: { success?: boolean } };
      expect(whFacade.ok).toBe(true);
      expect(whFacade.value?.success).toBe(true);

      // List via typed facade on s.a
      const listFacade = (await s.a.direct(
        "stripe.facade.listActiveSubscriptions",
        {
          headers: { cookie: user.cookie },
          query: {},
        },
      )) as { ok: boolean; status: number; value?: Array<{ plan: string }> };
      expect(listFacade.ok).toBe(true);
      expect(listFacade.value).toHaveLength(1);

      // Billing portal via typed facade on s.b
      const portalFacade = (await s.b.direct(
        "stripe.facade.createBillingPortal",
        {
          headers: { cookie: user.cookie, origin: s.profile.origin },
          body: { returnUrl: "/", disableRedirect: true },
        },
      )) as { ok: boolean; status: number; value?: { url?: string } };
      expect(portalFacade.ok).toBe(true);
      expect(portalFacade.value?.url).toContain("/billing-portal/");

      // Cancel via typed facade on s.a
      const cancelFacade = (await s.a.direct(
        "stripe.facade.cancelSubscription",
        {
          headers: { cookie: user.cookie, origin: s.profile.origin },
          body: { returnUrl: "/", disableRedirect: true },
        },
      )) as { ok: boolean; status: number; value?: { url?: string } };
      expect(cancelFacade.ok).toBe(true);

      // Success redirect via typed facade on s.b
      const successFacade = (await s.b.direct(
        "stripe.facade.subscriptionSuccess",
        {
          headers: { cookie: user.cookie },
          query: { callbackURL: "/ok", checkoutSessionId: csId },
        },
      )) as { ok: boolean; status: number; value?: { location?: string } };
      expect(successFacade.ok).toBe(true);
      expect(successFacade.status).toBe(302);
      expect(successFacade.value?.location).toBe(`${s.profile.origin}/ok`);

      // Restore via typed facade on s.a (after pending cancel webhook)
      const stripeSub = peer.getSubscription(csObj.subscription!)!;
      stripeSub.cancel_at_period_end = true;
      stripeSub.canceled_at = Math.floor(Date.now() / 1000);
      expect(
        (
          await sendSignedWebhook(
            s.b,
            JSON.stringify(
              buildStripeEvent("customer.subscription.updated", {
                ...stripeSub,
              }),
            ),
          )
        ).status,
      ).toBe(200);
      const restoreFacade = (await s.a.direct(
        "stripe.facade.restoreSubscription",
        {
          headers: { cookie: user.cookie, origin: s.profile.origin },
          body: {},
        },
      )) as { ok: boolean; status: number; value?: { cancel_at_period_end?: boolean } };
      expect(restoreFacade.ok).toBe(true);
      expect(restoreFacade.value?.cancel_at_period_end).toBe(false);

      // Probe endpoints are strictly server-only / never mounted on public HTTP
      const probeLeak = await s.b.get("/stripe.facade.upgradeSubscription");
      expect(probeLeak.status).toBe(404);

      // HTTP webhook triggers onEvent & onCustomerCreate effects on upstream and embedded hosts;
      // standalone Blood HTTP server strictly strips probe hook fixtures (`includeProbeFixtures: false`)
      // while the sidecar probe still emits webhook effects during direct facade invocation.
      const pingEv = JSON.stringify(
        buildStripeEvent("customer.updated", { id: "cus_ping" }),
      );
      expect((await sendSignedWebhook(s.a, pingEv)).status).toBe(200);
      const trace = await record(s);
      const hookNames = trace.effects.hooks.map((h) => h.name);
      expect(hookNames).toContain(STRIPE_EFFECTS.onEvent);
      expect(hookNames).toContain(STRIPE_EFFECTS.onSubscriptionComplete);
      if (s.pairing.bloodMode !== "standalone") {
        expect(hookNames).toContain(STRIPE_EFFECTS.onCustomerCreate);
      } else if (s.pairing.a === "blood") {
        expect(hookNames).not.toContain(STRIPE_EFFECTS.onCustomerCreate);
      }
    });
  });

  it("matches upstream schema via schema CLI check/preview/apply across Stripe profiles", async () => {
    const schemaTool = await ensureSchemaTool();
    for (const profile of [
      stripeOrgProfile,
      stripeMappedSchemaProfile,
      stripeNoSubscriptionProfile,
    ]) {
      await withDatabase(async (dbUrl) => {
        // 1. Fresh DB: Blood schema CLI apply creates exact schema, check passes, preview empty
        const tmpDir = await mkdtemp("/tmp/bloody-stripe-schema-");
        try {
          const cfgPath = join(tmpDir, "auth.toml");
          await writeFile(
            cfgPath,
            renderBloodHostConfig(withOrigin(profile, "http://127.0.0.1:3000"), {
              includeProbeFixtures: false,
            }),
            "utf8",
          );
          const env = {
            ...process.env,
            BETTER_AUTH_URL: "http://127.0.0.1:3000",
            BETTER_AUTH_SECRET: profile.keys.secret,
            DATABASE_URL: dbUrl,
          };
          const previewBefore = spawnSync(schemaTool, ["preview", cfgPath], {
            env,
            encoding: "utf8",
          });
          expect(previewBefore.status, previewBefore.stderr).toBe(0);
          expect(previewBefore.stdout.trim().length).toBeGreaterThan(0);

          const apply = spawnSync(schemaTool, ["apply", cfgPath], {
            env,
            encoding: "utf8",
          });
          expect(apply.status, apply.stderr).toBe(0);

          const checkAfterApply = spawnSync(schemaTool, ["check", cfgPath], {
            env,
            encoding: "utf8",
          });
          expect(checkAfterApply.status, checkAfterApply.stderr).toBe(0);

          // 2. Reference Better Auth migration on top of Blood-applied schema must succeed with zero drift
          await migrateReference(profile, dbUrl);
          const checkAfterRef = spawnSync(schemaTool, ["check", cfgPath], {
            env,
            encoding: "utf8",
          });
          expect(checkAfterRef.status, checkAfterRef.stderr).toBe(0);

          const previewAfterRef = spawnSync(schemaTool, ["preview", cfgPath], {
            env,
            encoding: "utf8",
          });
          expect(previewAfterRef.status, previewAfterRef.stderr).toBe(0);
          expect(previewAfterRef.stdout.trim()).toBe("");
        } finally {
          await rm(tmpDir, { recursive: true, force: true });
        }
      });
    }
  });

  it("validates profile config, renders max_header_bytes=8192 TOML, and never leaks Stripe secrets", async () => {
    // Profile validation rejects unknown keys and invalid values
    expect(() =>
      parseStripeConfig({
        apiKeyEnv: "K",
        webhookSecretEnv: "W",
        unknownKey: true,
      }),
    ).toThrow();
    expect(() =>
      parseStripeConfig({
        apiKeyEnv: "",
        webhookSecretEnv: "W",
      }),
    ).toThrow();
    expect(() =>
      parseStripeConfig({
        apiKeyEnv: "K",
        webhookSecretEnv: "W",
        webhookToleranceSeconds: 100_000,
      }),
    ).toThrow();
    expect(() =>
      parseStripeConfig({
        apiKeyEnv: "K",
        webhookSecretEnv: "W",
        schema: { subscription: { modelName: 123 as unknown as string } },
      }),
    ).toThrow();
    expect(() =>
      parseStripeConfig({
        apiKeyEnv: "K",
        webhookSecretEnv: "W",
        schema: { subscription: { fields: { unknownField: "col" } } },
      }),
    ).toThrow();
    expect(() =>
      parseStripeConfig({
        apiKeyEnv: "K",
        webhookSecretEnv: "W",
        schema: { subscription: { fields: { plan: "bad col!" } } },
      }),
    ).toThrow();
    expect(() =>
      parseStripeConfig({
        apiKeyEnv: "K",
        webhookSecretEnv: "W",
        schema: { user: { fields: { stripeCustomerId: 42 as unknown as string } } },
      }),
    ).toThrow();

    // Rendered TOML uses max_header_bytes = 8192 and env var names ONLY (never secret values)
    const rendered = renderBloodHostConfig(
      withOrigin(stripeProfile, "http://127.0.0.1:3000"),
      { includeProbeFixtures: false },
    );
    expect(rendered).toContain("max_header_bytes = 8192");
    expect(rendered).toContain("[auth.stripe]");
    expect(rendered).toContain(`api_key_env = "${STRIPE_ENV.apiKey}"`);
    expect(rendered).toContain(
      `webhook_secret_env = "${STRIPE_ENV.webhookSecret}"`,
    );
    expect(rendered).not.toContain(STRIPE_API_KEY);
    expect(rendered).not.toContain(STRIPE_WEBHOOK_SECRET);
    expect(rendered).not.toContain("on_event_effects");
    expect(rendered).not.toContain("on_customer_create_effects");
    const probeRendered = renderBloodHostConfig(
      withOrigin(stripeProfile, "http://127.0.0.1:3000"),
      { includeProbeFixtures: true },
    );
    expect(probeRendered).toContain("on_event_effects");
    expect(probeRendered).toContain("on_customer_create_effects");

    // Startup failure with invalid TOML never leaks Stripe secrets to stderr/stdout
    const hosts = await ensureBloodHosts();
    const tmpDir = await mkdtemp("/tmp/bloody-stripe-redact-");
    try {
      const badTomlPath = join(tmpDir, "bad.toml");
      await writeFile(
        badTomlPath,
        rendered.replace(
          'authority = "postgres"',
          'authority = "unsupported_db"',
        ),
        "utf8",
      );
      const output = await new Promise<string>((resolveOut) => {
        const child = spawn(hosts.server, ["--config", badTomlPath], {
          env: {
            ...process.env,
            BETTER_AUTH_URL: "http://127.0.0.1:3000",
            BETTER_AUTH_SECRET: stripeProfile.keys.secret,
            DATABASE_URL: "postgresql://127.0.0.1:5432/unused",
            [STRIPE_ENV.apiKey]: STRIPE_API_KEY,
            [STRIPE_ENV.webhookSecret]: STRIPE_WEBHOOK_SECRET,
          },
          stdio: ["ignore", "pipe", "pipe"],
        });
        let combined = "";
        child.stdout.on("data", (c) => {
          combined += String(c);
        });
        child.stderr.on("data", (c) => {
          combined += String(c);
        });
        child.on("exit", () => resolveOut(combined));
      });
      expect(output).not.toContain(STRIPE_API_KEY);
      expect(output).not.toContain(STRIPE_WEBHOOK_SECRET);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});
