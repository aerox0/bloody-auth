import type {
  Profile,
  ProfileOrganizationConfig,
  ProfileStripeConfig,
  ProfileStripePlanConfig,
} from "../harness/profile.js";
import { defaultProfile } from "./default.js";
import { mappingProfile } from "./mappings.js";

export const STRIPE_ENV = {
  apiKey: "BLOOD_TEST_STRIPE_API_KEY",
  webhookSecret: "BLOOD_TEST_STRIPE_WEBHOOK_SECRET",
  apiBaseUrl: "BLOOD_TEST_STRIPE_API_BASE_URL",
  trustRoots: "BLOOD_TEST_STRIPE_CA_FILE",
} as const;

export const STRIPE_EFFECTS = {
  onCustomerCreate: "stripe.onCustomerCreate",
  onOrgCustomerCreate: "stripe.org.onCustomerCreate",
  onEvent: "stripe.onEvent",
  onSubscriptionComplete: "stripe.onSubscriptionComplete",
  onSubscriptionCreated: "stripe.onSubscriptionCreated",
  onSubscriptionUpdate: "stripe.onSubscriptionUpdate",
  onSubscriptionCancel: "stripe.onSubscriptionCancel",
  onSubscriptionDeleted: "stripe.onSubscriptionDeleted",
  onTrialStart: "stripe.onTrialStart",
  onTrialEnd: "stripe.onTrialEnd",
  onTrialExpired: "stripe.onTrialExpired",
} as const;

export function defaultStripePlans(): ProfileStripePlanConfig[] {
  return [
    {
      name: "starter",
      priceId: "price_starter_monthly",
      lookupKey: "starter_monthly",
      annualDiscountPriceId: "price_starter_annual",
      annualDiscountLookupKey: "starter_annual",
      limits: { projects: 5, storageGb: 10 },
    },
    {
      name: "pro",
      priceId: "price_pro_monthly",
      lookupKey: "pro_monthly",
      annualDiscountPriceId: "price_pro_annual",
      annualDiscountLookupKey: "pro_annual",
      limits: { projects: 50, storageGb: 100 },
      freeTrial: {
        days: 14,
        onTrialStartEffects: [STRIPE_EFFECTS.onTrialStart],
        onTrialEndEffects: [STRIPE_EFFECTS.onTrialEnd],
        onTrialExpiredEffects: [STRIPE_EFFECTS.onTrialExpired],
      },
    },
    {
      name: "team",
      priceId: "price_team_base",
      seatPriceId: "price_team_seat",
      prorationBehavior: "create_prorations",
      limits: { projects: 200, seats: 25 },
      lineItems: [
        { price: "price_team_addon_a" },
        { price: "price_shared_addon" },
      ],
    },
    {
      name: "enterprise",
      priceId: "price_enterprise_base",
      seatPriceId: "price_enterprise_seat",
      prorationBehavior: "always_invoice",
      limits: { projects: 1000, seats: 500 },
      lineItems: [
        { price: "price_shared_addon" },
        { price: "price_ent_addon_b" },
      ],
    },
  ];
}

function baseStripeConfig(
  overrides: Partial<ProfileStripeConfig> = {},
): ProfileStripeConfig {
  return {
    apiKeyEnv: STRIPE_ENV.apiKey,
    webhookSecretEnv: STRIPE_ENV.webhookSecret,
    apiBaseUrlEnv: STRIPE_ENV.apiBaseUrl,
    trustRootsEnv: STRIPE_ENV.trustRoots,
    allowPrivateIps: true,
    webhookToleranceSeconds: 300,
    createCustomerOnSignUp: true,
    onCustomerCreateEffects: [STRIPE_EFFECTS.onCustomerCreate],
    onEventEffects: [STRIPE_EFFECTS.onEvent],
    subscription: {
      enabled: true,
      authorizeReferenceMode: "none",
      plans: defaultStripePlans().filter((p) => !p.seatPriceId),
      onSubscriptionCompleteEffects: [STRIPE_EFFECTS.onSubscriptionComplete],
      onSubscriptionCreatedEffects: [STRIPE_EFFECTS.onSubscriptionCreated],
      onSubscriptionUpdateEffects: [STRIPE_EFFECTS.onSubscriptionUpdate],
      onSubscriptionCancelEffects: [STRIPE_EFFECTS.onSubscriptionCancel],
      onSubscriptionDeletedEffects: [STRIPE_EFFECTS.onSubscriptionDeleted],
    },
    ...overrides,
  };
}

function stripeOrganizationPlugin(): ProfileOrganizationConfig {
  return {
    allowUserToCreateOrganization: true,
    creatorRole: "owner",
    membershipLimit: 100,
    invitationLimit: 100,
    invitationExpiresIn: 172_800,
    cancelPendingInvitationsOnReInvite: false,
    requireEmailVerificationOnInvitation: false,
    disableOrganizationDeletion: false,
    teams: { enabled: false },
    dynamicAccessControl: { enabled: false },
  };
}

export const stripeProfile: Profile = {
  ...defaultProfile,
  id: "stripe",
  options: {
    ...defaultProfile.options,
    user: {
      changeEmail: {
        enabled: true,
        updateEmailWithoutVerification: true,
      },
    },
    advanced: {
      ...defaultProfile.options.advanced,
      disableOriginCheck: false,
    },
  },
  stripe: baseStripeConfig(),
};

export const stripeOrgProfile: Profile = {
  ...defaultProfile,
  id: "stripe-org",
  organization: stripeOrganizationPlugin(),
  stripe: baseStripeConfig({
    organization: {
      enabled: true,
      onCustomerCreateEffects: [STRIPE_EFFECTS.onOrgCustomerCreate],
    },
    subscription: {
      enabled: true,
      authorizeReferenceMode: "org_owner_admin",
      plans: defaultStripePlans(),
      onSubscriptionCompleteEffects: [STRIPE_EFFECTS.onSubscriptionComplete],
      onSubscriptionCreatedEffects: [STRIPE_EFFECTS.onSubscriptionCreated],
      onSubscriptionUpdateEffects: [STRIPE_EFFECTS.onSubscriptionUpdate],
      onSubscriptionCancelEffects: [STRIPE_EFFECTS.onSubscriptionCancel],
      onSubscriptionDeletedEffects: [STRIPE_EFFECTS.onSubscriptionDeleted],
    },
  }),
};

export const stripeOrgNoAuthorizeProfile: Profile = {
  ...defaultProfile,
  id: "stripe-org-no-authz",
  organization: stripeOrganizationPlugin(),
  stripe: baseStripeConfig({
    organization: { enabled: true },
    subscription: {
      enabled: true,
      authorizeReferenceMode: "none",
      plans: defaultStripePlans(),
    },
  }),
};

export const stripeNoSubscriptionProfile: Profile = {
  ...defaultProfile,
  id: "stripe-no-subscription",
  stripe: baseStripeConfig({
    subscription: { enabled: false },
  }),
};

export const stripeDisabledProfile: Profile = {
  ...defaultProfile,
  id: "stripe-disabled",
};

export const stripeRequireEmailVerificationProfile: Profile = {
  ...defaultProfile,
  id: "stripe-require-email-verification",
  stripe: baseStripeConfig({
    subscription: {
      enabled: true,
      requireEmailVerification: true,
      authorizeReferenceMode: "none",
      plans: defaultStripePlans().filter((p) => !p.seatPriceId),
    },
  }),
};

export const stripeToleranceProfile: Profile = {
  ...defaultProfile,
  id: "stripe-tolerance",
  stripe: baseStripeConfig({
    webhookToleranceSeconds: 60,
  }),
};

export const stripeMappedSchemaProfile: Profile = {
  ...mappingProfile("uuid", "renamed"),
  id: "stripe-mapped-schema",
  stripe: baseStripeConfig({
    schema: {
      subscription: {
        modelName: "billing_subscriptions",
        fields: {
          plan: "plan_name",
          referenceId: "ref_id",
          stripeCustomerId: "stripe_cust_id",
          stripeSubscriptionId: "stripe_sub_id",
          cancelAtPeriodEnd: "cancel_at_end",
        },
      },
      user: {
        fields: {
          stripeCustomerId: "stripe_customer_ref",
        },
      },
    },
  }),
};

export const stripeSerialSchemaProfile: Profile = {
  ...defaultProfile,
  id: "stripe-serial-schema",
  options: {
    ...defaultProfile.options,
    advanced: {
      ...defaultProfile.options.advanced,
      database: { generateId: "serial" },
    },
  },
  stripe: baseStripeConfig(),
};

export default stripeProfile;
