import { spawnSync } from "node:child_process";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "bun:test";
import { ensureTypesTool } from "../harness/probes.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TYPES_DIR = resolve(COMPAT_ROOT, "types");
const NODE_MODULES_DIR = resolve(COMPAT_ROOT, "node_modules");
const TSC_BIN = resolve(NODE_MODULES_DIR, ".bin/tsc");

const SYNTHETIC_SECRET = "synthetic-types-secret-0123456789abcdef-never-emit";
const SYNTHETIC_DB_PASSWORD = "synthetic-types-db-password-never-emit";
const SYNTHETIC_DB_URL = `postgresql://postgres:${SYNTHETIC_DB_PASSWORD}@127.0.0.1:1/unused_types_db`;
const SYNTHETIC_ORIGIN = "https://auth.declarations-fixture.invalid";

function declarationConfigToml(): string {
  return [
    "[auth]",
    'origin_env = "BETTER_AUTH_URL"',
    'secret_env = "BETTER_AUTH_SECRET"',
    'database_url_env = "DATABASE_URL"',
    'base_path = "/api/auth"',
    'schema = "public"',
    'authority = "postgres"',
    'id_generation = "text"',
    "session_expires_in = 604800",
    "max_body_bytes = 1048576",
    "max_header_bytes = 8192",
    "plugins = []",
    "",
    "[auth.features]",
    "email_and_password = true",
    "email_verification = false",
    "session_cache = false",
    "organization = true",
    "username = true",
    "custom_session = true",
    "additional_fields = true",
    "two_factor = false",
    "passkey = false",
    "",
    "[auth.organization]",
    "enabled = true",
    "teams_enabled = true",
    "dynamic_access_control_enabled = true",
    "",
    "[[auth.organization.statements]]",
    'resource = "organization"',
    'actions = ["update", "delete"]',
    "",
    "[[auth.organization.statements]]",
    'resource = "member"',
    'actions = ["create", "update", "delete"]',
    "",
    "[[auth.organization.statements]]",
    'resource = "invitation"',
    'actions = ["create", "cancel"]',
    "",
    "[[auth.organization.statements]]",
    'resource = "team"',
    'actions = ["create", "update", "delete"]',
    "",
    "[[auth.organization.statements]]",
    'resource = "ac"',
    'actions = ["create", "read", "update", "delete"]',
    "",
    "[[auth.organization.role_statements]]",
    'role = "owner"',
    'resource = "organization"',
    'actions = ["update", "delete"]',
    "",
    "[[auth.organization.role_statements]]",
    'role = "admin"',
    'resource = "organization"',
    'actions = ["update"]',
    "",
    "[[auth.organization.role_statements]]",
    'role = "member"',
    'resource = "ac"',
    'actions = ["read"]',
    "",
    "[[auth.organization.role_statements]]",
    'role = "billingAdmin"',
    'resource = "organization"',
    'actions = ["update"]',
    "",
    "[auth.username]",
    "enabled = true",
    "",
    "[auth.custom_session]",
    "enabled = true",
    "include_user = true",
    "include_session = true",
    "",
    "[[auth.custom_session.fields]]",
    'name = "teamLabel"',
    'source = "user.teamCode"',
    "",
    "[[auth.custom_session.fields]]",
    'name = "leakedBillingSecret"',
    'source = "user.billingSecret"',
    "",
    "[[auth.models]]",
    'model = "user"',
    'table = "user"',
    "",
    "[[auth.models.additional_fields]]",
    'name = "teamCode"',
    'type = "string"',
    "required = true",
    "input = true",
    "returned = true",
    "",
    "[[auth.models.additional_fields]]",
    'name = "billingSecret"',
    'type = "string"',
    "required = false",
    "input = false",
    "returned = false",
    "",
    "[[auth.models]]",
    'model = "session"',
    'table = "session"',
    "",
    "[[auth.models.additional_fields]]",
    'name = "tenantRegion"',
    'type = "string"',
    "required = true",
    "input = true",
    "returned = true",
    "",
    "[[auth.models.additional_fields]]",
    'name = "sessionSecret"',
    'type = "string"',
    "required = false",
    "input = false",
    "returned = false",
    "",
    "[[auth.models]]",
    'model = "organization"',
    'table = "organization"',
    "",
    "[[auth.models.additional_fields]]",
    'name = "orgCode"',
    'type = "string"',
    "required = true",
    "input = true",
    "returned = true",
    "",
    "[[auth.models.additional_fields]]",
    'name = "orgPrivateKey"',
    'type = "string"',
    "required = false",
    "input = false",
    "returned = false",
    "",
    "[[auth.models]]",
    'model = "member"',
    'table = "member"',
    "",
    "[[auth.models.additional_fields]]",
    'name = "seatLabel"',
    'type = "string"',
    "required = false",
    "input = true",
    "returned = true",
    "",
    "[[auth.models.additional_fields]]",
    'name = "memberInternalNote"',
    'type = "string"',
    "required = false",
    "input = false",
    "returned = false",
    "",
    "[[auth.models]]",
    'model = "team"',
    'table = "team"',
    "",
    "[[auth.models.additional_fields]]",
    'name = "costCenter"',
    'type = "string"',
    "required = false",
    "input = true",
    "returned = true",
    "",
    "[[auth.models.additional_fields]]",
    'name = "teamSecretNote"',
    'type = "string"',
    "required = false",
    "input = false",
    "returned = false",
    "",
    "[[auth.models]]",
    'model = "invitation"',
    'table = "invitation"',
    "",
    "[[auth.models.additional_fields]]",
    'name = "inviteTag"',
    'type = "string"',
    "required = false",
    "input = true",
    "returned = true",
    "",
    "[[auth.models.additional_fields]]",
    'name = "inviteAuditSecret"',
    'type = "string"',
    "required = false",
    "input = false",
    "returned = false",
    "",
    "[[auth.models]]",
    'model = "organizationRole"',
    'table = "organizationRole"',
    "",
    "[[auth.models.additional_fields]]",
    'name = "roleTag"',
    'type = "string"',
    "required = false",
    "input = true",
    "returned = true",
    "",
    "[[auth.models.additional_fields]]",
    'name = "roleAuditSecret"',
    'type = "string"',
    "required = false",
    "input = false",
    "returned = false",
    "",
  ].join("\n");
}

function referenceAuthSource(): string {
  return `import { betterAuth } from "better-auth";
import { customSession, organization, username } from "better-auth/plugins";
import { createAccessControl } from "better-auth/plugins/access";

const ac = createAccessControl({
  organization: ["update", "delete"],
  member: ["create", "update", "delete"],
  invitation: ["create", "cancel"],
  team: ["create", "update", "delete"],
  ac: ["create", "read", "update", "delete"],
} as const);

const roles = {
  owner: ac.newRole({ organization: ["update", "delete"] }),
  admin: ac.newRole({ organization: ["update"] }),
  member: ac.newRole({ ac: ["read"] }),
  billingAdmin: ac.newRole({ organization: ["update"] }),
};

const baseOptions = {
  user: {
    additionalFields: {
      teamCode: {
        type: "string" as const,
        required: true as const,
        input: true as const,
        returned: true as const,
      },
      billingSecret: {
        type: "string" as const,
        required: false as const,
        input: false as const,
        returned: false as const,
      },
    },
  },
  session: {
    additionalFields: {
      tenantRegion: {
        type: "string" as const,
        required: true as const,
        input: true as const,
        returned: true as const,
      },
      sessionSecret: {
        type: "string" as const,
        required: false as const,
        input: false as const,
        returned: false as const,
      },
    },
  },
  plugins: [
    organization({
      ac,
      roles,
      teams: { enabled: true },
      dynamicAccessControl: { enabled: true },
      schema: {
        organization: {
          additionalFields: {
            orgCode: {
              type: "string" as const,
              required: true as const,
              input: true as const,
              returned: true as const,
            },
            orgPrivateKey: {
              type: "string" as const,
              required: false as const,
              input: false as const,
              returned: false as const,
            },
          },
        },
        member: {
          additionalFields: {
            seatLabel: {
              type: "string" as const,
              required: false as const,
              input: true as const,
              returned: true as const,
            },
            memberInternalNote: {
              type: "string" as const,
              required: false as const,
              input: false as const,
              returned: false as const,
            },
          },
        },
        team: {
          additionalFields: {
            costCenter: {
              type: "string" as const,
              required: false as const,
              input: true as const,
              returned: true as const,
            },
            teamSecretNote: {
              type: "string" as const,
              required: false as const,
              input: false as const,
              returned: false as const,
            },
          },
        },
        invitation: {
          additionalFields: {
            inviteTag: {
              type: "string" as const,
              required: false as const,
              input: true as const,
              returned: true as const,
            },
            inviteAuditSecret: {
              type: "string" as const,
              required: false as const,
              input: false as const,
              returned: false as const,
            },
          },
        },
        organizationRole: {
          additionalFields: {
            roleTag: {
              type: "string" as const,
              required: false as const,
              input: true as const,
              returned: true as const,
            },
            roleAuditSecret: {
              type: "string" as const,
              required: false as const,
              input: false as const,
              returned: false as const,
            },
          },
        },
      },
    }),
    username(),
  ],
};

export const auth = betterAuth({
  ...baseOptions,
  plugins: [
    ...baseOptions.plugins,
    customSession(async ({ user, session }) => {
      return {
        user,
        session,
        teamLabel: user.teamCode,
      };
    }, baseOptions),
  ],
});
`;
}

function toolEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    BETTER_AUTH_URL: SYNTHETIC_ORIGIN,
    BETTER_AUTH_SECRET: SYNTHETIC_SECRET,
    DATABASE_URL: SYNTHETIC_DB_URL,
    ...extra,
  };
  delete env.BETTER_AUTH_SECRETS;
  return env;
}

async function runIsolatedTsc(
  authFileName: "auth.ts" | "auth.d.ts",
  authContent: string,
): Promise<{ exitCode: number; output: string }> {
  await mkdir("/tmp/opencode", { recursive: true });
  const dir = await mkdtemp("/tmp/opencode/bloody-auth-tsc-");
  try {
    await symlink(NODE_MODULES_DIR, join(dir, "node_modules"));
    await writeFile(
      join(dir, "package.json"),
      '{"type":"module"}\n',
      "utf8",
    );
    await copyFile(join(TYPES_DIR, "tsconfig.json"), join(dir, "tsconfig.json"));
    await copyFile(join(TYPES_DIR, "consumer.ts"), join(dir, "consumer.ts"));
    await writeFile(join(dir, authFileName), authContent, "utf8");
    const run = spawnSync(
      process.execPath,
      ["--bun", TSC_BIN, "-p", join(dir, "tsconfig.json"), "--noEmit"],
      {
        cwd: dir,
        encoding: "utf8",
        timeout: 60_000,
      },
    );
    return {
      exitCode: run.status ?? 1,
      output: `${run.stdout ?? ""}\n${run.stderr ?? ""}`.trim(),
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

describe("public Better Auth client declarations", () => {
  it("keeps type-only imports", async () => {
    const typesBin = await ensureTypesTool();
    await mkdir("/tmp/opencode", { recursive: true });
    const dir = await mkdtemp("/tmp/opencode/bloody-auth-types-");
    try {
      const configPath = join(dir, "config.toml");
      const outPath = join(dir, "auth.d.ts");
      const outPathSecond = join(dir, "auth-second.d.ts");
      await writeFile(configPath, declarationConfigToml(), {
        encoding: "utf8",
        mode: 0o600,
      });

      const firstRun = spawnSync(typesBin, ["types", configPath, outPath], {
        cwd: dir,
        env: toolEnv(),
        encoding: "utf8",
        timeout: 30_000,
      });
      expect(firstRun.status, firstRun.stderr).toBe(0);

      const secondRun = spawnSync(
        typesBin,
        ["types", configPath, outPathSecond],
        {
          cwd: dir,
          env: toolEnv(),
          encoding: "utf8",
          timeout: 30_000,
        },
      );
      expect(secondRun.status, secondRun.stderr).toBe(0);

      const emitted = await readFile(outPath, "utf8");
      const emittedSecond = await readFile(outPathSecond, "utf8");
      expect(emitted).toBe(emittedSecond);

      const reference = await runIsolatedTsc("auth.ts", referenceAuthSource());
      const generated = await runIsolatedTsc("auth.d.ts", emitted);
      const referenceExit = reference.exitCode;
      const generatedExit = generated.exitCode;

      expect(
        [referenceExit, generatedExit],
        `reference:\n${reference.output}\n\ngenerated:\n${generated.output}`,
      ).toEqual([0, 0]);

      // Private / hidden storage fields must never appear anywhere in emitted declarations
      expect(emitted).not.toContain("billingSecret");
      expect(emitted).not.toContain("leakedBillingSecret");
      expect(emitted).not.toContain("sessionSecret");
      expect(emitted).not.toContain("orgPrivateKey");
      expect(emitted).not.toContain("memberInternalNote");
      expect(emitted).not.toContain("teamSecretNote");
      expect(emitted).not.toContain("inviteAuditSecret");
      expect(emitted).not.toContain("roleAuditSecret");
      expect(emitted).not.toContain("memberCount");
      expect(emitted).not.toContain("membershipKey");

      // Server-only / hidden endpoints, phantom core plugins, and disabled plugins must not appear
      expect(emitted).not.toContain('"email_links"');
      expect(emitted).not.toContain("isAnonymous");
      expect(emitted).not.toContain('"/set-password"');
      expect(emitted).not.toMatch(/\bsetPassword\b/);
      expect(emitted).not.toContain("addMember");
      expect(emitted).not.toContain("two-factor");
      expect(emitted).not.toContain("passkey");

      // List endpoints emit array shapes and plugin sign-in emits AuthUser
      expect(emitted).toContain("{ members: AuthMember[]; total: number }");
      expect(emitted).toMatch(/signInUsername:.*user: AuthUser/);

      // Secrets, DB URLs, origins, and env var names must never leak
      expect(emitted).not.toContain(SYNTHETIC_SECRET);
      expect(emitted).not.toContain(SYNTHETIC_DB_PASSWORD);
      expect(emitted).not.toContain(SYNTHETIC_DB_URL);
      expect(emitted).not.toContain(SYNTHETIC_ORIGIN);
      expect(emitted).not.toContain("BETTER_AUTH_SECRET");
      expect(emitted).not.toContain("DATABASE_URL");
      expect(emitted).not.toContain("BETTER_AUTH_URL");

      // Strict type-only module: every import must be `import type`, zero runtime statements
      const lines = emitted
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.startsWith("//"));
      for (const line of lines) {
        if (line.startsWith("import ")) {
          expect(line.startsWith("import type ")).toBe(true);
        }
        expect(line).not.toMatch(/^(const|let|var|function|class)\s+/);
        expect(line).not.toMatch(/^export\s+(const|let|var|function|class|default)\s+/);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rejects malformed arguments and invalid config without leaking secrets", async () => {
    const typesBin = await ensureTypesTool();
    await mkdir("/tmp/opencode", { recursive: true });
    const dir = await mkdtemp("/tmp/opencode/bloody-auth-types-err-");
    try {
      const badArgs = spawnSync(typesBin, ["wrong"], {
        cwd: dir,
        env: toolEnv(),
        encoding: "utf8",
        timeout: 15_000,
      });
      expect(badArgs.status).not.toBe(0);
      expect(badArgs.stderr).toContain("usage:");
      expect(badArgs.stderr).not.toContain(SYNTHETIC_SECRET);
      expect(badArgs.stderr).not.toContain(SYNTHETIC_DB_PASSWORD);

      const badConfigPath = join(dir, "invalid.toml");
      const outPath = join(dir, "should-not-exist.d.ts");
      await writeFile(
        badConfigPath,
        [
          "[auth]",
          'origin_env = "BETTER_AUTH_URL"',
          'secret_env = "BETTER_AUTH_SECRET"',
          'database_url_env = "DATABASE_URL"',
          'authority = "postgres"',
          'plugins = ["unsupported-plugin"]',
          "max_header_bytes = 8192",
          "",
        ].join("\n"),
        "utf8",
      );

      const badConfigRun = spawnSync(
        typesBin,
        ["types", badConfigPath, outPath],
        {
          cwd: dir,
          env: toolEnv(),
          encoding: "utf8",
          timeout: 15_000,
        },
      );
      expect(badConfigRun.status).not.toBe(0);
      expect(badConfigRun.stderr).not.toContain(SYNTHETIC_SECRET);
      expect(badConfigRun.stderr).not.toContain(SYNTHETIC_DB_PASSWORD);
      expect(badConfigRun.stderr).not.toContain(SYNTHETIC_DB_URL);
      expect(badConfigRun.stderr).not.toContain(SYNTHETIC_ORIGIN);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
