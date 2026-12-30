import { spawn } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { runPair, scenario } from "../harness/pair.js";
import {
  referenceAuthOptions,
  referenceProfile,
  type Profile,
} from "../harness/profile.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { pinnedReference } from "../harness/vectors.js";
import {
  ENVELOPE_CURRENT_SECRET,
  ENVELOPE_CURRENT_VERSION,
  ENVELOPE_LEGACY_SECRET,
  ENVELOPE_PREVIOUS_SECRET,
  ENVELOPE_PREVIOUS_VERSION,
  ENVELOPE_PURPOSES,
  ENVELOPE_ROTATED_SECRET,
  ENVELOPE_WRONG_SECRET,
  envelopesPlainProfile,
  envelopesProfile,
  envelopesRetiredProfile,
  envelopesRotatedProfile,
} from "../profiles/envelopes.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

function expectString(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`${label} must be a string`);
  }
  return value;
}

function mutateHexChar(hex: string, index: number): string {
  const current = hex[index];
  if (current === undefined) {
    throw new Error(`hex index ${index} is out of range`);
  }
  const replacement = current === "0" ? "1" : "0";
  return `${hex.slice(0, index)}${replacement}${hex.slice(index + 1)}`;
}

function envelopeHex(value: string, version: number): string {
  const prefix = `$ba$${version}$`;
  expect(value.startsWith(prefix)).toBe(true);
  return value.slice(prefix.length);
}

async function expectSafeFailure(
  promise: Promise<unknown>,
  forbidden: readonly string[],
): Promise<Error> {
  try {
    await promise;
  } catch (error) {
    const failure = error instanceof Error ? error : new Error(String(error));
    const text = `${failure.name}:${failure.message}`;
    for (const value of forbidden) {
      if (value.length > 0) {
        expect(text).not.toContain(value);
      }
    }
    return failure;
  }
  throw new Error("expected operation to reject");
}

async function expectSafeAuthFailure(
  promise: Promise<unknown>,
  code: string,
  forbidden: readonly string[],
): Promise<void> {
  const failure = await expectSafeFailure(promise, forbidden);
  expect(failure.name).toBe(code);
}

const BASE_FORBIDDEN = [
  ENVELOPE_CURRENT_SECRET,
  ENVELOPE_PREVIOUS_SECRET,
  ENVELOPE_LEGACY_SECRET,
  ENVELOPE_ROTATED_SECRET,
  ENVELOPE_WRONG_SECRET,
] as const;

scenario("envelopes", async (s) => {
  for (const operation of ["seal", "openSealed", "sealPurpose", "openPurpose"]) {
    for (const side of [s.a, s.b]) {
      const response = await side.request(`/${operation}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: s.profile.origin,
        },
        body: JSON.stringify({}),
      });
      expect(response.status).toBe(404);
      await response.text();
    }
  }

  // Required cross-peer versioned round trip in both directions.
  const value = expectString(
    await s.a.direct("seal", { plain: "fixture" }),
    "sealed value",
  );
  expect(value).toMatch(/^\$ba\$2\$[0-9a-f]+$/);
  expect(await s.b.direct("openSealed", { value })).toBe("fixture");
  const valueB = expectString(
    await s.b.direct("seal", { plain: "fixture" }),
    "sealed value B",
  );
  expect(valueB).toMatch(/^\$ba\$2\$[0-9a-f]+$/);
  expect(await s.a.direct("openSealed", { value: valueB })).toBe("fixture");
  expect(value).not.toContain(ENVELOPE_CURRENT_SECRET);
  expect(value).not.toContain(ENVELOPE_PREVIOUS_SECRET);
  expect(value).not.toContain(ENVELOPE_LEGACY_SECRET);
  expect(value).not.toContain("fixture");
  expect(envelopeHex(value, ENVELOPE_CURRENT_VERSION)).toMatch(
    /^[0-9a-f]{80,}$/,
  );

  // Empty and non-ASCII UTF-8 plaintexts round-trip unchanged.
  for (const plain of ["", "synthetic-é-😀-fixture"]) {
    const sealed = expectString(
      await s.a.direct("seal", { plain }),
      "sealed unicode value",
    );
    expect(sealed).toMatch(/^\$ba\$2\$[0-9a-f]+$/);
    expect(await s.b.direct("openSealed", { value: sealed })).toBe(plain);
  }

  // Legacy bare-hex and retained version-1 records from the pinned peer.
  const reference = await pinnedReference();
  const legacyBare = await reference.crypto.symmetricEncrypt({
    key: ENVELOPE_LEGACY_SECRET,
    data: "legacy-fixture",
  });
  expect(legacyBare).toMatch(/^[0-9a-f]+$/);
  expect(legacyBare).not.toContain("$ba$");
  expect(await s.a.direct("openSealed", { value: legacyBare })).toBe(
    "legacy-fixture",
  );
  expect(await s.b.direct("openSealed", { value: legacyBare })).toBe(
    "legacy-fixture",
  );

  const rotated = await reference.crypto.symmetricEncrypt({
    key: {
      keys: new Map([[ENVELOPE_PREVIOUS_VERSION, ENVELOPE_PREVIOUS_SECRET]]),
      currentVersion: ENVELOPE_PREVIOUS_VERSION,
    },
    data: "retained-fixture",
  });
  expect(rotated).toMatch(/^\$ba\$1\$/);
  expect(await s.a.direct("openSealed", { value: rotated })).toBe(
    "retained-fixture",
  );
  expect(await s.b.direct("openSealed", { value: rotated })).toBe(
    "retained-fixture",
  );

  // Wrong key, unknown version, malformed envelopes and tampering fail closed
  // with sanitized errors.
  const wrongKey = await reference.crypto.symmetricEncrypt({
    key: {
      keys: new Map([[ENVELOPE_CURRENT_VERSION, ENVELOPE_WRONG_SECRET]]),
      currentVersion: ENVELOPE_CURRENT_VERSION,
    },
    data: "fixture",
  });
  const sealedHex = envelopeHex(value, ENVELOPE_CURRENT_VERSION);
  const tamperedCiphertext = `$ba$2$${mutateHexChar(sealedHex, 48)}`;
  const tamperedTag = `$ba$2$${mutateHexChar(sealedHex, sealedHex.length - 1)}`;
  const tamperedNonce = `$ba$2$${mutateHexChar(sealedHex, 0)}`;
  const tamperedLength = `$ba$2$${sealedHex}00`;
  const unknownVersion = value.replace("$ba$2$", "$ba$9$");

  for (const side of [s.a, s.b]) {
    await expectSafeAuthFailure(
      side.direct("openSealed", { value: wrongKey }),
      "envelope_authentication_failed",
      [...BASE_FORBIDDEN, wrongKey],
    );
    await expectSafeAuthFailure(
      side.direct("openSealed", { value: unknownVersion }),
      "unknown_key_version",
      [...BASE_FORBIDDEN, unknownVersion],
    );
    for (const tampered of [
      tamperedCiphertext,
      tamperedTag,
      tamperedNonce,
      tamperedLength,
    ]) {
      await expectSafeAuthFailure(
        side.direct("openSealed", { value: tampered }),
        "envelope_authentication_failed",
        [...BASE_FORBIDDEN, tampered, "fixture"],
      );
    }
    for (const malformed of [
      "",
      "00",
      "zz",
      "$ba$",
      "$ba$2$",
      "$ba$2$zz",
      "$ba$abc$00",
      "$ba$-1$00",
      `$ba$2$${sealedHex.slice(0, -1)}`,
      "$ba$99999999999999999999999999$00",
    ]) {
      await expectSafeAuthFailure(
        side.direct("openSealed", { value: malformed }),
        "invalid_envelope",
        [...BASE_FORBIDDEN, malformed],
      );
    }
    await expectSafeFailure(side.direct("seal", {}), [...BASE_FORBIDDEN]);
    await expectSafeFailure(side.direct("seal", { plain: 7 }), [
      ...BASE_FORBIDDEN,
    ]);
    await expectSafeFailure(side.direct("openSealed", {}), [
      ...BASE_FORBIDDEN,
    ]);
    await expectSafeFailure(side.direct("openSealed", { value: 7 }), [
      ...BASE_FORBIDDEN,
    ]);
  }

  // All five OAuth purposes are isolated and round-trip in both directions.
  for (const purpose of ENVELOPE_PURPOSES) {
    const plain = `purpose-fixture-${purpose}`;
    const fromA = expectString(
      await s.a.direct("sealPurpose", { purpose, plain }),
      "purpose sealed value A",
    );
    expect(fromA).toMatch(/^\$ba\$2\$[0-9a-f]+$/);
    expect(await s.b.direct("openPurpose", { purpose, value: fromA })).toBe(
      plain,
    );
    const fromB = expectString(
      await s.b.direct("sealPurpose", { purpose, plain }),
      "purpose sealed value B",
    );
    expect(fromB).toMatch(/^\$ba\$2\$[0-9a-f]+$/);
    expect(await s.a.direct("openPurpose", { purpose, value: fromB })).toBe(
      plain,
    );
    expect(fromA).not.toContain(plain);
    expect(fromA).not.toContain(ENVELOPE_CURRENT_SECRET);
  }

  // Wrong purpose, unknown purpose, and invalid purpose input.
  const statePlain = "purpose-fixture-oauth-state-cookie";
  const stateSealed = expectString(
    await s.a.direct("sealPurpose", {
      purpose: "oauth-state-cookie",
      plain: statePlain,
    }),
    "state purpose sealed value",
  );
  for (const purpose of ENVELOPE_PURPOSES) {
    if (purpose === "oauth-state-cookie") continue;
    for (const side of [s.a, s.b]) {
      await expectSafeAuthFailure(
        side.direct("openPurpose", { purpose, value: stateSealed }),
        "envelope_authentication_failed",
        [...BASE_FORBIDDEN, statePlain, stateSealed],
      );
    }
  }
  for (const side of [s.a, s.b]) {
    for (const purpose of ["", "unknown-purpose", "oauth-state-cookie "]) {
      await expectSafeAuthFailure(
        side.direct("sealPurpose", { purpose, plain: "fixture" }),
        "invalid_purpose",
        [...BASE_FORBIDDEN, purpose],
      );
      await expectSafeAuthFailure(
        side.direct("openPurpose", { purpose, value: stateSealed }),
        "invalid_purpose",
        [...BASE_FORBIDDEN, stateSealed],
      );
    }
    await expectSafeFailure(side.direct("sealPurpose", { plain: "x" }), [
      ...BASE_FORBIDDEN,
    ]);
    await expectSafeFailure(
      side.direct("openPurpose", { purpose: "oauth-state-cookie" }),
      [...BASE_FORBIDDEN],
    );
  }

  // Purpose keys retain previous versions and legacy fallback secrets.
  const purpose = "oauth-proxy-package";
  const purposePlain = "purpose-fixture-rotated";
  const purposeV1 = await reference.crypto.symmetricEncrypt({
    key: reference.purpose.derivePurposeKey(
      {
        keys: new Map([[ENVELOPE_PREVIOUS_VERSION, ENVELOPE_PREVIOUS_SECRET]]),
        currentVersion: ENVELOPE_PREVIOUS_VERSION,
      },
      purpose,
    ),
    data: purposePlain,
  });
  expect(purposeV1).toMatch(/^\$ba\$1\$/);
  expect(
    await s.a.direct("openPurpose", { purpose, value: purposeV1 }),
  ).toBe(purposePlain);
  const purposeLegacy = await reference.crypto.symmetricEncrypt({
    key: reference.purpose.derivePurposeKey(ENVELOPE_LEGACY_SECRET, purpose),
    data: purposePlain,
  });
  expect(purposeLegacy).not.toContain("$ba$");
  expect(
    await s.b.direct("openPurpose", { purpose, value: purposeLegacy }),
  ).toBe(purposePlain);
});

describe("envelopes profiles and startup", () => {
  it(
    "maps versioned keys, retained versions and legacy secrets explicitly",
    () => {
      const reference = referenceProfile(envelopesProfile);
      expect(reference.keys).toEqual(envelopesProfile.keys);
      const options = referenceAuthOptions(reference, { marker: "database" });
      expect(options.secrets).toEqual([
        {
          version: ENVELOPE_CURRENT_VERSION,
          value: ENVELOPE_CURRENT_SECRET,
        },
        {
          version: ENVELOPE_PREVIOUS_VERSION,
          value: ENVELOPE_PREVIOUS_SECRET,
        },
      ]);
      expect(options.secret).toBe(ENVELOPE_LEGACY_SECRET);
      expect(options.database).toEqual({ marker: "database" });

      const rotated = referenceAuthOptions(
        referenceProfile(envelopesRotatedProfile),
        {},
      );
      expect(rotated.secrets).toEqual([
        { version: 3, value: ENVELOPE_ROTATED_SECRET },
        {
          version: ENVELOPE_CURRENT_VERSION,
          value: ENVELOPE_CURRENT_SECRET,
        },
        {
          version: ENVELOPE_PREVIOUS_VERSION,
          value: ENVELOPE_PREVIOUS_SECRET,
        },
      ]);
      expect(rotated.secret).toBe(ENVELOPE_LEGACY_SECRET);

      const retired = referenceAuthOptions(
        referenceProfile(envelopesRetiredProfile),
        {},
      );
      expect(retired.secrets).toEqual([
        {
          version: ENVELOPE_CURRENT_VERSION,
          value: ENVELOPE_CURRENT_SECRET,
        },
      ]);
      expect(retired.secret).toBe("");

      const plain = referenceAuthOptions(
        referenceProfile(envelopesPlainProfile),
        {},
      );
      expect(plain.secret).toBe(ENVELOPE_CURRENT_SECRET);
      expect(plain.secrets).toBeUndefined();

      const toml = renderBloodHostConfig(envelopesProfile);
      expect(toml).toContain('secret_env = "BETTER_AUTH_SECRET"');
      expect(toml).toContain('secrets_env = "BETTER_AUTH_SECRETS"');
      expect(toml).not.toContain(ENVELOPE_CURRENT_SECRET);
      expect(toml).not.toContain(ENVELOPE_PREVIOUS_SECRET);
      expect(toml).not.toContain(ENVELOPE_LEGACY_SECRET);
    },
  );

  it("rejects invalid key ring profile configurations", () => {
    const withKeys = (keys: unknown): Profile =>
      ({ ...envelopesProfile, keys }) as unknown as Profile;
    const invalidKeys: unknown[] = [
      {},
      { secret: "" },
      { secret: ENVELOPE_CURRENT_SECRET, extra: true },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: "2",
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: -1,
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 1.5,
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        previous: "not-an-array",
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        previous: [{ secret: ENVELOPE_PREVIOUS_SECRET }],
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        previous: [
          { version: 2, secret: ENVELOPE_PREVIOUS_SECRET },
        ],
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        previous: [
          { version: 1, secret: ENVELOPE_PREVIOUS_SECRET },
          { version: 1, secret: ENVELOPE_WRONG_SECRET },
        ],
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        previous: [{ version: 1, secret: "" }],
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        previous: [{ version: 1, secret: ENVELOPE_PREVIOUS_SECRET, extra: 1 }],
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        legacySecret: "",
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        version: 2,
        legacySecret: 7,
      },
      {
        secret: ENVELOPE_CURRENT_SECRET,
        legacySecret: ENVELOPE_LEGACY_SECRET,
      },
    ];
    for (const keys of invalidKeys) {
      expect(() => referenceProfile(withKeys(keys))).toThrow();
    }
    expect(() =>
      referenceProfile(
        withKeys({
          secret: ENVELOPE_CURRENT_SECRET,
          version: 2,
          previous: [{ version: 1, secret: ENVELOPE_PREVIOUS_SECRET }],
          legacySecret: ENVELOPE_LEGACY_SECRET,
        }),
      ),
    ).not.toThrow();
  });

  it(
    "rejects invalid BETTER_AUTH_SECRETS key rings at host startup without leaking secrets",
    async () => {
      const hosts = await ensureBloodHosts();
      const toml = renderBloodHostConfig(envelopesProfile);
      await mkdir("/tmp/opencode", { recursive: true });
      const directory = await mkdtemp("/tmp/opencode/envelopes-startup-");
      const configPath = join(directory, "config.toml");
      const dbUrl =
        "postgresql://postgres:synthetic-envelopes-password@127.0.0.1:1/unused";
      const cases: Array<{ secrets: string; secret?: string }> = [
        {
          secrets: `${ENVELOPE_CURRENT_VERSION}:${ENVELOPE_CURRENT_SECRET},1:${ENVELOPE_PREVIOUS_SECRET},1:${ENVELOPE_WRONG_SECRET}`,
        },
        {
          secrets: `${ENVELOPE_CURRENT_VERSION}:${ENVELOPE_CURRENT_SECRET},2:${ENVELOPE_WRONG_SECRET}`,
        },
        {
          secrets: `${ENVELOPE_CURRENT_VERSION}:,1:${ENVELOPE_PREVIOUS_SECRET}`,
        },
        {
          secrets: `abc:${ENVELOPE_CURRENT_SECRET}`,
        },
        {
          secrets: `-1:${ENVELOPE_CURRENT_SECRET}`,
        },
        {
          secrets: `${ENVELOPE_CURRENT_VERSION}:${ENVELOPE_CURRENT_SECRET},`,
        },
        {
          secrets: `${ENVELOPE_CURRENT_VERSION}:${ENVELOPE_CURRENT_SECRET},1:`,
        },
      ];
      try {
        await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });
        for (const entry of cases) {
          for (const binary of [hosts.server, hosts.probe]) {
            const env: NodeJS.ProcessEnv = {
              ...process.env,
              BETTER_AUTH_URL: envelopesProfile.origin,
              BETTER_AUTH_SECRETS: entry.secrets,
              DATABASE_URL: dbUrl,
            };
            if (entry.secret !== undefined) {
              env.BETTER_AUTH_SECRET = entry.secret;
            } else {
              delete env.BETTER_AUTH_SECRET;
            }
            const result = await new Promise<{
              exitCode: number | null;
              stderr: string;
              ready: boolean;
            }>((resolve, reject) => {
              const child = spawn(binary, ["serve", configPath], {
                cwd: process.cwd(),
                env,
                stdio: ["ignore", "pipe", "pipe"],
              });
              let stderr = "";
              let stdout = "";
              let ready = false;
              child.stderr.on("data", (chunk: Buffer) => {
                stderr = `${stderr}${chunk.toString("utf8")}`.slice(-8192);
              });
              child.stdout.on("data", (chunk: Buffer) => {
                stdout += chunk.toString("utf8");
                for (const line of stdout.split("\n")) {
                  const trimmed = line.trim();
                  if (!trimmed) continue;
                  try {
                    const parsed = JSON.parse(trimmed) as { kind?: string };
                    if (parsed.kind === "ready") ready = true;
                  } catch {
                    // Ignore non-JSON output while waiting for exit.
                  }
                }
              });
              const timer = setTimeout(() => {
                child.kill("SIGKILL");
                reject(new Error("Timed out waiting for invalid key startup"));
              }, 10_000);
              child.once("error", (error) => {
                clearTimeout(timer);
                reject(error);
              });
              child.once("exit", (code) => {
                clearTimeout(timer);
                resolve({ exitCode: code, stderr, ready });
              });
            });
            expect(result.exitCode).not.toBe(0);
            expect(result.exitCode).not.toBeNull();
            expect(result.ready).toBe(false);
            expect(result.stderr).toContain("invalid_config");
            for (const secret of BASE_FORBIDDEN) {
              expect(result.stderr).not.toContain(secret);
            }
            expect(result.stderr).not.toContain(
              "synthetic-envelopes-password",
            );
          }
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
    { timeout: 180_000 },
  );

  it(
    "keeps plain single-secret mode as bare hex with independent peer interop",
    async () => {
      await runPair(envelopesPlainProfile, async (s) => {
        const reference = await pinnedReference();
        const sealed = expectString(
          await s.a.direct("seal", { plain: "plain-fixture" }),
          "plain sealed value",
        );
        expect(sealed).toMatch(/^[0-9a-f]+$/);
        expect(sealed).not.toContain("$ba$");
        expect(sealed).not.toContain(ENVELOPE_CURRENT_SECRET);
        expect(
          await reference.crypto.symmetricDecrypt({
            key: ENVELOPE_CURRENT_SECRET,
            data: sealed,
          }),
        ).toBe("plain-fixture");
        const peerSealed = await reference.crypto.symmetricEncrypt({
          key: ENVELOPE_CURRENT_SECRET,
          data: "peer-plain-fixture",
        });
        expect(await s.b.direct("openSealed", { value: peerSealed })).toBe(
          "peer-plain-fixture",
        );
        const sealedB = expectString(
          await s.b.direct("seal", { plain: "plain-fixture" }),
          "plain sealed value B",
        );
        expect(await s.a.direct("openSealed", { value: sealedB })).toBe(
          "plain-fixture",
        );
        for (const side of [s.a, s.b]) {
          await expectSafeAuthFailure(
            side.direct("openSealed", {
              value: `$ba$2$${sealed}`,
            }),
            "invalid_envelope",
            [...BASE_FORBIDDEN],
          );
          await expectSafeFailure(side.direct("openSealed", { value: "" }), [
            ...BASE_FORBIDDEN,
          ]);
          await expectSafeFailure(
            side.direct("openSealed", { value: "zz" }),
            [...BASE_FORBIDDEN],
          );
        }
      });
    },
  );

  it(
    "rejects retired versions and missing legacy fallback in a current-only key ring",
    async () => {
      await runPair(envelopesRetiredProfile, async (s) => {
        const reference = await pinnedReference();
        const retiredV1 = await reference.crypto.symmetricEncrypt({
          key: {
            keys: new Map([
              [ENVELOPE_PREVIOUS_VERSION, ENVELOPE_PREVIOUS_SECRET],
            ]),
            currentVersion: ENVELOPE_PREVIOUS_VERSION,
          },
          data: "retired-v1-fixture",
        });
        expect(retiredV1).toMatch(/^\$ba\$1\$/);
        const legacyBare = await reference.crypto.symmetricEncrypt({
          key: ENVELOPE_LEGACY_SECRET,
          data: "legacy-fixture",
        });
        const sealed = expectString(
          await s.a.direct("seal", { plain: "retired-fixture" }),
          "retired sealed value",
        );
        expect(sealed).toMatch(/^\$ba\$2\$[0-9a-f]+$/);
        expect(await s.b.direct("openSealed", { value: sealed })).toBe(
          "retired-fixture",
        );
        for (const side of [s.a, s.b]) {
          await expectSafeAuthFailure(
            side.direct("openSealed", { value: retiredV1 }),
            "unknown_key_version",
            [...BASE_FORBIDDEN, retiredV1],
          );
          await expectSafeAuthFailure(
            side.direct("openSealed", { value: legacyBare }),
            "missing_legacy_secret",
            [...BASE_FORBIDDEN, legacyBare],
          );
          const legacyPurpose = await reference.crypto.symmetricEncrypt({
            key: reference.purpose.derivePurposeKey(
              ENVELOPE_LEGACY_SECRET,
              "oauth-state-cookie",
            ),
            data: "legacy-purpose-fixture",
          });
          await expectSafeAuthFailure(
            side.direct("openPurpose", {
              purpose: "oauth-state-cookie",
              value: legacyPurpose,
            }),
            "missing_legacy_secret",
            [...BASE_FORBIDDEN, legacyPurpose],
          );
        }
      });
    },
  );

  it(
    "rotates to version 3 while retaining versions 2 and 1 and the legacy fallback",
    async () => {
      await runPair(envelopesRotatedProfile, async (s) => {
        const reference = await pinnedReference();
        const sealed = expectString(
          await s.a.direct("seal", { plain: "rotated-fixture" }),
          "rotated sealed value",
        );
        expect(sealed).toMatch(/^\$ba\$3\$[0-9a-f]+$/);
        expect(await s.b.direct("openSealed", { value: sealed })).toBe(
          "rotated-fixture",
        );
        const v2 = await reference.crypto.symmetricEncrypt({
          key: {
            keys: new Map([[ENVELOPE_CURRENT_VERSION, ENVELOPE_CURRENT_SECRET]]),
            currentVersion: ENVELOPE_CURRENT_VERSION,
          },
          data: "version-two-fixture",
        });
        const v1 = await reference.crypto.symmetricEncrypt({
          key: {
            keys: new Map([
              [ENVELOPE_PREVIOUS_VERSION, ENVELOPE_PREVIOUS_SECRET],
            ]),
            currentVersion: ENVELOPE_PREVIOUS_VERSION,
          },
          data: "version-one-fixture",
        });
        const legacy = await reference.crypto.symmetricEncrypt({
          key: ENVELOPE_LEGACY_SECRET,
          data: "legacy-rotated-fixture",
        });
        expect(await s.a.direct("openSealed", { value: v2 })).toBe(
          "version-two-fixture",
        );
        expect(await s.b.direct("openSealed", { value: v1 })).toBe(
          "version-one-fixture",
        );
        expect(await s.a.direct("openSealed", { value: legacy })).toBe(
          "legacy-rotated-fixture",
        );
        const purposeSealed = expectString(
          await s.b.direct("sealPurpose", {
            purpose: "oauth-link-session-token",
            plain: "rotated-purpose-fixture",
          }),
          "rotated purpose sealed value",
        );
        expect(purposeSealed).toMatch(/^\$ba\$3\$[0-9a-f]+$/);
        expect(
          await s.a.direct("openPurpose", {
            purpose: "oauth-link-session-token",
            value: purposeSealed,
          }),
        ).toBe("rotated-purpose-fixture");
      });
    },
  );
});
