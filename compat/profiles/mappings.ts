import { randomBytes } from "node:crypto";
import type { Profile, ProfileOptions } from "../harness/profile.js";
import { defaultProfile } from "./default.js";

export type MappingIdMode = "text" | "uuid" | "serial" | "configured";

export type MappingSchemaMode = "default" | "renamed";

function generateIdOption(idMode: MappingIdMode): unknown {
  if (idMode === "uuid") return "uuid";
  if (idMode === "serial") return "serial";
  if (idMode === "configured") {
    return {
      fixture: "deterministic",
      prefix: "cfg_",
      start: 1,
    };
  }
  return undefined;
}

export function mappingProfile(
  idMode: MappingIdMode,
  schemaMode: MappingSchemaMode,
): Profile {
  const renamed = schemaMode === "renamed";
  const userModel = renamed
    ? {
        modelName: "app_user",
        fields: {
          name: "full_name",
          email: "email_address",
          emailVerified: "email_verified",
          image: "avatar_url",
          createdAt: "created_at",
          updatedAt: "updated_at",
        },
        additionalFields: {
          internal: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "internal-default",
            fieldName: "internal_note",
          },
          publicNote: {
            type: "string",
            required: false,
            input: true,
            returned: true,
            fieldName: "public_note",
          },
        },
      }
    : {
        additionalFields: {
          internal: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "internal-default",
          },
          publicNote: {
            type: "string",
            required: false,
            input: true,
            returned: true,
            fieldName: "public_note",
          },
        },
      };
  const sessionModel = renamed
    ? {
        modelName: "app_session",
        fields: {
          expiresAt: "expires_at",
          token: "session_token",
          createdAt: "created_at",
          updatedAt: "updated_at",
          ipAddress: "ip_address",
          userAgent: "user_agent",
          userId: "user_id",
        },
        additionalFields: {
          sessionInternal: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "session-hidden",
            fieldName: "session_internal",
          },
        },
      }
    : {
        additionalFields: {
          sessionInternal: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "session-hidden",
          },
        },
      };
  const accountModel = renamed
    ? {
        modelName: "app_account",
        fields: {
          accountId: "account_id",
          providerId: "provider_id",
          userId: "user_id",
          accessToken: "access_token",
          refreshToken: "refresh_token",
          idToken: "id_token",
          accessTokenExpiresAt: "access_token_expires_at",
          refreshTokenExpiresAt: "refresh_token_expires_at",
          scope: "scope",
          password: "password_hash",
          createdAt: "created_at",
          updatedAt: "updated_at",
        },
        additionalFields: {
          credentialMeta: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "cred-meta",
            fieldName: "credential_meta",
          },
        },
      }
    : {
        additionalFields: {
          credentialMeta: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "cred-meta",
          },
        },
      };
  const verificationModel = renamed
    ? {
        modelName: "app_verification",
        fields: {
          identifier: "identifier_value",
          value: "stored_value",
          expiresAt: "expires_at",
          createdAt: "created_at",
          updatedAt: "updated_at",
        },
        additionalFields: {
          verificationInternal: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "ver-hidden",
            fieldName: "verification_internal",
          },
        },
      }
    : {
        additionalFields: {
          verificationInternal: {
            type: "string",
            required: false,
            input: false,
            returned: false,
            defaultValue: "ver-hidden",
          },
        },
      };
  const rateLimitModel = renamed
    ? {
        enabled: false,
        storage: "database",
        window: 10,
        max: 100,
        modelName: "app_rate_limit",
        fields: {
          key: "limit_key",
          count: "hit_count",
          lastRequest: "last_request",
        },
      }
    : undefined;

  const advancedDatabase =
    idMode === "text" ? undefined : { generateId: generateIdOption(idMode) };

  const options: Record<string, unknown> = {
    emailAndPassword: { enabled: true },
    session: {
      cookieCache: { enabled: false },
      ...sessionModel,
    },
    user: userModel,
    account: accountModel,
    verification: verificationModel,
    logger: { disabled: true },
    telemetry: { enabled: false },
    advanced: {
      disableOriginCheck: false,
      disableCSRFCheck: false,
      ...(advancedDatabase ? { database: advancedDatabase } : {}),
    },
  };
  if (rateLimitModel !== undefined) {
    options.rateLimit = rateLimitModel;
  }

  return {
    ...defaultProfile,
    id: `mappings-${idMode}-${schemaMode}`,
    schema: renamed ? "auth_alt" : "public",
    keys: {
      secret: randomBytes(32).toString("base64url"),
    },
    options: options as ProfileOptions,
    fixture: () => {
      const id = randomBytes(8).toString("hex");
      return {
        user: {
          name: `Synthetic Mapping ${id}`,
          email: `mapping-${id}@example.test`,
          password: `synthetic-mapping-${randomBytes(16).toString("hex")}`,
        },
      };
    },
  };
}

export const mappingsProfile: Profile = mappingProfile("text", "default");

export default mappingsProfile;
