import { describe, expect, it } from "bun:test";
import { profileForCase } from "../harness/pair.js";
import { livePeers, startReference } from "../harness/peer.js";
import {
  referenceAuthOptions,
  referenceProfile,
  withOrigin,
  type Profile,
} from "../harness/profile.js";
import { defaultProfile } from "../profiles/default.js";

describe("scenario profiles", () => {
  it("falls back to default only for explicit baseline case stems", async () => {
    const baseline = await profileForCase("/synthetic/control.test.ts");
    expect(baseline.id).toBe("default");
    await expect(
      profileForCase("/synthetic/unknown-case.test.ts"),
    ).rejects.toThrow(/profiles\/unknown-case\.ts/);
  });

  it("rejects unsupported callbacks and non-serializable option data", () => {
    const withOptions = (options: Record<string, unknown>): Profile =>
      ({
        ...defaultProfile,
        options: { ...defaultProfile.options, ...options },
      }) as unknown as Profile;

    expect(() =>
      referenceProfile(withOptions({ onEvent: () => undefined })),
    ).toThrow(/function.*options\.onEvent/i);
    expect(() => referenceProfile(withOptions({ missing: undefined }))).toThrow(
      /undefined.*options\.missing/i,
    );
    expect(() =>
      referenceProfile(withOptions({ when: new Date(0) })),
    ).toThrow(/plain object.*options\.when/i);
    expect(() => referenceProfile(withOptions({ map: new Map() }))).toThrow(
      /plain object.*options\.map/i,
    );
    expect(() => referenceProfile(withOptions({ count: Number.NaN }))).toThrow(
      /finite number.*options\.count/i,
    );
    expect(() =>
      referenceProfile(withOptions({ baseURL: "http://127.0.0.1:1" })),
    ).toThrow(/reserved.*baseURL/i);
  });

  it("rejects unsupported trustedOrigins values", () => {
    const profile = {
      ...defaultProfile,
      options: {
        ...defaultProfile.options,
        trustedOrigins: () => ["https://extra.example.test"],
      },
    } as unknown as Profile;
    expect(() => referenceProfile(profile)).toThrow(
      /trustedOrigins.*string array/i,
    );
    const mixed = {
      ...defaultProfile,
      options: {
        ...defaultProfile.options,
        trustedOrigins: ["https://extra.example.test", 42],
      },
    } as unknown as Profile;
    expect(() => referenceProfile(mixed)).toThrow(
      /trustedOrigins\[1\].*string/i,
    );
  });

  it("merges additional trusted origins with the public origin", () => {
    const profile = {
      ...defaultProfile,
      options: {
        ...defaultProfile.options,
        trustedOrigins: [
          "https://extra.example.test",
          defaultProfile.origin,
          "https://extra.example.test",
          "https://second.example.test",
        ],
      },
    } as unknown as Profile;
    const reference = referenceProfile(profile);
    const auth = referenceAuthOptions(reference, { marker: "database" });
    expect(auth.trustedOrigins).toEqual([
      defaultProfile.origin,
      "https://extra.example.test",
      "https://second.example.test",
    ]);
    expect(auth.baseURL).toBe(defaultProfile.origin);
    expect(auth.basePath).toBe(defaultProfile.basePath);
    expect(auth.secret).toBe(defaultProfile.keys.secret);
    expect(auth.database).toEqual({ marker: "database" });
  });

  it("keeps the fixture factory in the parent and serializable effects for workers", () => {
    const profile: Profile = {
      ...defaultProfile,
      effects: {
        hooks: [{ hook: "user.create.after", name: "user.afterCreate" }],
        deliveries: [
          {
            delivery: "emailVerification",
            name: "email.verification",
            channel: "email",
          },
        ],
      },
    };
    const reference = referenceProfile(profile);
    expect("fixture" in reference).toBe(false);
    expect(reference.effects).toEqual(profile.effects);
    expect(reference.effects).not.toBe(profile.effects);
    expect(typeof profile.fixture).toBe("function");
    expect(profile.fixture().user.email).toMatch(/@example\.test$/);
  });

  it("rejects unsupported option callbacks before spawning a reference worker", async () => {
    const profile = {
      ...defaultProfile,
      options: {
        ...defaultProfile.options,
        hooks: { after: () => undefined },
      },
    } as unknown as Profile;
    await expect(
      startReference(
        profile,
        "postgresql://postgres:synthetic@127.0.0.1:1/synthetic",
      ),
    ).rejects.toThrow(/function.*options\.hooks\.after/i);
    expect(livePeers.size).toBe(0);
  });

  it("maps configured generateId fixtures to reference callbacks", () => {
    const base = defaultProfile;
    const configured = {
      ...base,
      options: {
        ...base.options,
        advanced: {
          database: {
            generateId: { fixture: "deterministic", prefix: "cfg_", start: 1 },
          },
        },
      },
    } as unknown as Profile;
    const reference = referenceProfile(configured);
    const options = referenceAuthOptions(reference, { marker: "database" });
    const advanced = options.advanced as {
      database: { generateId: (input: { model?: string }) => string };
    };
    expect(typeof advanced.database.generateId).toBe("function");
    expect(advanced.database.generateId({ model: "user" })).toBe("cfg_user-1");
    expect(advanced.database.generateId({ model: "account" })).toBe("cfg_account-1");
    expect(advanced.database.generateId({ model: "user" })).toBe("cfg_user-2");

    const prefixed = {
      ...base,
      options: {
        ...base.options,
        advanced: {
          database: {
            generateId: { fixture: "prefixed", prefix: "prod_" },
          },
        },
      },
    } as unknown as Profile;
    const prefixedOptions = referenceAuthOptions(referenceProfile(prefixed), {
      marker: "database",
    });
    const prefixedFn = (
      prefixedOptions.advanced as {
        database: { generateId: (input: { model?: string }) => string };
      }
    ).database.generateId;
    const generated = prefixedFn({ model: "user" });
    expect(generated).toMatch(/^prod_[A-Za-z0-9]{32}$/);

    const text = {
      ...base,
      options: {
        ...base.options,
        advanced: { database: { generateId: "text" } },
      },
    } as unknown as Profile;
    const textOptions = referenceAuthOptions(referenceProfile(text), {
      marker: "database",
    });
    expect(
      (textOptions.advanced as { database: { generateId?: unknown } }).database
        .generateId,
    ).toBeUndefined();
  });

  it("rejects unsupported configured generateId fixtures", () => {
    const withFixture = (generateId: unknown): Profile =>
      ({
        ...defaultProfile,
        options: {
          ...defaultProfile.options,
          advanced: { database: { generateId } },
        },
      }) as unknown as Profile;
    expect(() =>
      referenceProfile(withFixture({ fixture: "unknown", prefix: "x_" })),
    ).toThrow(/generateId|fixture/i);
    expect(() =>
      referenceProfile(withFixture({ fixture: "deterministic", prefix: "" })),
    ).toThrow(/prefix/i);
    expect(() =>
      referenceProfile(withFixture({ fixture: "deterministic", prefix: "x_", start: -1 })),
    ).toThrow(/start/i);
    expect(() => referenceProfile(withFixture(false))).toThrow(
      /generateId|fixture/i,
    );
    expect(() => referenceProfile(withFixture("bogus"))).toThrow(
      /generateId/i,
    );
  });

  it("serializes mapping options without functions", () => {
    const mappingOptions = {
      ...defaultProfile.options,
      user: {
        modelName: "app_user",
        fields: { email: "email_address" },
        additionalFields: {
          internal: {
            type: "string",
            input: false,
            returned: false,
            defaultValue: "hidden",
          },
        },
      },
      session: {
        cookieCache: { enabled: false },
        additionalFields: {
          sessionInternal: {
            type: "string",
            input: false,
            returned: false,
            defaultValue: "session-hidden",
          },
        },
      },
    };
    const profile = {
      ...defaultProfile,
      options: mappingOptions,
    } as unknown as Profile;
    const reference = referenceProfile(profile);
    expect<unknown>(reference.options).toEqual(mappingOptions);
    expect(() =>
      referenceProfile({
        ...profile,
        options: {
          ...mappingOptions,
          user: {
            ...mappingOptions.user,
            additionalFields: {
              bad: { type: "string", transform: { input: () => "x" } },
            },
          },
        },
      } as unknown as Profile),
    ).toThrow(/function/i);
  });

  it("overrides only the public origin for a run", () => {
    const original = defaultProfile;
    const origin = "http://127.0.0.1:54321";
    const runProfile = withOrigin(original, origin);
    expect(runProfile.origin).toBe(origin);
    expect(runProfile.id).toBe(original.id);
    expect(runProfile.basePath).toBe(original.basePath);
    expect(runProfile.fixture).toBe(original.fixture);
    expect(original.origin).toBe("http://127.0.0.1:4317");
  });
});
