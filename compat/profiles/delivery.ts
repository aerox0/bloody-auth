import { randomBytes } from "node:crypto";
import type { Profile, ProfileDeliveryConfig } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export const DELIVERY_TEMPLATE_EMAIL = "email.verification";
export const DELIVERY_TEMPLATE_SMS = "sms.verification";
export const DELIVERY_EMAIL_EFFECT = "email.delivery";
export const DELIVERY_SMS_EFFECT = "sms.delivery";

export const DELIVERY_ENV = {
  emailUrl: "BLOOD_TEST_DELIVERY_EMAIL_URL",
  emailToken: "BLOOD_TEST_DELIVERY_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_DELIVERY_SMS_URL",
  smsToken: "BLOOD_TEST_DELIVERY_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_DELIVERY_CA_FILE",
} as const;

export const DELIVERY_FAILURE_ENV = {
  emailUrl: "BLOOD_TEST_DELIVERY_FAIL_EMAIL_URL",
  emailToken: "BLOOD_TEST_DELIVERY_FAIL_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_DELIVERY_FAIL_SMS_URL",
  smsToken: "BLOOD_TEST_DELIVERY_FAIL_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_DELIVERY_FAIL_CA_FILE",
} as const;

export const DELIVERY_TIMEOUT_ENV = {
  emailUrl: "BLOOD_TEST_DELIVERY_TIMEOUT_EMAIL_URL",
  emailToken: "BLOOD_TEST_DELIVERY_TIMEOUT_EMAIL_TOKEN",
  smsUrl: "BLOOD_TEST_DELIVERY_TIMEOUT_SMS_URL",
  smsToken: "BLOOD_TEST_DELIVERY_TIMEOUT_SMS_TOKEN",
  trustRoots: "BLOOD_TEST_DELIVERY_TIMEOUT_CA_FILE",
} as const;

type DeliveryEnvNames = {
  emailUrl: string;
  emailToken: string;
  smsUrl: string;
  smsToken: string;
  trustRoots: string;
};

function deliveryConfig(
  env: DeliveryEnvNames,
  timeoutMs: number,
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
    sms: {
      urlEnv: env.smsUrl,
      tokenEnv: env.smsToken,
      timeoutMs,
      maxResponseBytes: 4096,
    },
    templates: [
      {
        name: DELIVERY_TEMPLATE_EMAIL,
        channel: "email",
        body: "Hello {{name}}, verify {{url:link}}",
        link: "https://example.test/verify?token={{url:token}}",
      },
      {
        name: DELIVERY_TEMPLATE_SMS,
        channel: "sms",
        body: "Code for {{name}}: {{code}} ({{url:link}})",
        link: "https://example.test/sms?token={{url:token}}",
      },
    ],
  };
}

function deliveryProfileFor(
  id: string,
  env: DeliveryEnvNames,
  timeoutMs: number,
): Profile {
  return {
    ...defaultProfile,
    id,
    keys: {
      secret: randomBytes(32).toString("base64url"),
    },
    options: {
      ...defaultProfile.options,
      emailAndPassword: { enabled: true },
      advanced: {
        disableOriginCheck: false,
        disableCSRFCheck: false,
      },
    },
    delivery: deliveryConfig(env, timeoutMs),
    effects: {
      deliveries: [
        {
          delivery: "delivery",
          name: DELIVERY_EMAIL_EFFECT,
          channel: "email",
          template: DELIVERY_TEMPLATE_EMAIL,
        },
        {
          delivery: "delivery",
          name: DELIVERY_SMS_EFFECT,
          channel: "sms",
          template: DELIVERY_TEMPLATE_SMS,
        },
      ],
    },
  };
}

export const deliveryProfile: Profile = deliveryProfileFor(
  "delivery",
  DELIVERY_ENV,
  1000,
);

export const deliveryFailureProfile: Profile = deliveryProfileFor(
  "delivery-failure",
  DELIVERY_FAILURE_ENV,
  1000,
);

export const deliveryTimeoutProfile: Profile = deliveryProfileFor(
  "delivery-timeout",
  DELIVERY_TIMEOUT_ENV,
  150,
);

export default deliveryProfile;
