import { randomBytes } from "node:crypto";
import { Pool } from "pg";
import { afterAll, describe, expect, it } from "bun:test";
import {
  closeDatabaseFixture,
  queryAdmin,
  templateDatabaseName,
  withDatabase,
} from "../harness/database.js";
import {
  livePeers,
  migrateReference,
  startReference,
} from "../harness/peer.js";
import type { Profile } from "../harness/profile.js";
import { defaultProfile } from "../profiles/default.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

describe("isolated reference pair", () => {
  it("tears down a failed setup", async () => {
    let databaseName = "";
    const failure = await withDatabase(async (url) => {
      databaseName = new URL(url).pathname.slice(1);
      await migrateReference(defaultProfile, url);
      const peer = await startReference(defaultProfile, url);
      expect(peer.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
      expect(livePeers.size).toBe(1);
      throw new Error("fixture abort");
    }, { retainDatabase: false }).then(
      () => {
        throw new Error("expected setup to fail");
      },
      (error: unknown) => error as Error,
    );
    const remaining = await queryAdmin(
      "SELECT datname FROM pg_database WHERE datname = $1",
      [databaseName],
    );
    expect(databaseName).toMatch(/^bloody_auth_[0-9a-f]{16}$/);
    expect(failure.message).toBe("fixture abort");
    expect(remaining.rows).toHaveLength(0);
    expect(livePeers.size).toBe(0);
  });

  it("shares one migrated database between two peers and tears down", async () => {
    const fixture = defaultProfile.fixture();
    let databaseName = "";
    let urls: string[] = [];
    let tablesA: unknown;
    let tablesB: unknown;
    let signedInEmail: string | undefined;
    await withDatabase(async (url) => {
      databaseName = new URL(url).pathname.slice(1);
      await migrateReference(defaultProfile, url);
      const peerA = await startReference(defaultProfile, url);
      const peerB = await startReference(defaultProfile, url);
      urls = [peerA.url, peerB.url];
      expect(livePeers.size).toBe(2);
      tablesA = await peerA.direct("fixture.tables", {});
      tablesB = await peerB.direct("fixture.tables", {});
      await peerA.direct("signUpEmail", {
        body: {
          name: fixture.user.name,
          email: fixture.user.email,
          password: fixture.user.password,
        },
      });
      const signedIn = await peerB.direct("signInEmail", {
        body: { email: fixture.user.email, password: fixture.user.password },
      });
      signedInEmail = (signedIn as { user?: { email?: string } }).user?.email;
    }, { retainDatabase: false });
    const remaining = await queryAdmin(
      "SELECT datname FROM pg_database WHERE datname = $1",
      [databaseName],
    );
    expect(databaseName).toMatch(/^bloody_auth_[0-9a-f]{16}$/);
    expect(urls).toHaveLength(2);
    expect(urls[0]).not.toBe(urls[1]);
    expect(tablesA).toEqual(["account", "session", "user", "verification"]);
    expect(tablesB).toEqual(tablesA);
    expect(signedInEmail).toBe(fixture.user.email);
    expect(remaining.rows).toHaveLength(0);
    expect(livePeers.size).toBe(0);
  });

  it("sanitizes direct call errors without losing safe details", async () => {
    await withDatabase(async (url) => {
      await migrateReference(defaultProfile, url);
      const peer = await startReference(defaultProfile, url);
      const secret = defaultProfile.keys.secret;
      const password = new URL(url).password;
      const failure = await peer
        .direct("fixture.fail", {
          message: `synthetic direct failure ${url} ${secret}`,
        })
        .then(
          () => {
            throw new Error("expected direct call to fail");
          },
          (error: unknown) => error as Error,
        );
      expect(failure.message).toContain("synthetic direct failure");
      expect(failure.message).toContain("[redacted]");
      expect(failure.message).not.toContain(url);
      expect(failure.message).not.toContain(password);
      expect(failure.message).not.toContain(secret);
    }, { retainDatabase: false });
    expect(livePeers.size).toBe(0);
  });

  it("sanitizes migration errors without losing safe details", async () => {
    const canary = `canary_${randomBytes(8).toString("hex")}`;
    const migrationProfile: Profile = {
      ...defaultProfile,
      keys: { secret: canary },
      options: {
        ...defaultProfile.options,
        plugins: [
          {
            id: "migration-canary",
            schema: {
              migration_canary: {
                fields: {
                  name: { type: "string", required: true },
                  [canary]: { type: "string", required: true },
                },
              },
            },
          },
        ],
      },
    };
    let databaseName = "";
    const failure = await withDatabase(async (url) => {
      databaseName = new URL(url).pathname.slice(1);
      const setupPool = new Pool({ connectionString: url, max: 1 });
      try {
        await setupPool.query(
          `CREATE TABLE "migration_canary" ("id" text primary key not null, "name" text not null)`,
        );
        await setupPool.query(
          `INSERT INTO "migration_canary" ("id", "name") VALUES ('row-1', 'synthetic')`,
        );
      } finally {
        await setupPool.end();
      }
      await migrateReference(migrationProfile, url);
    }, { retainDatabase: false }).then(
      () => {
        throw new Error("expected migration to fail");
      },
      (error: unknown) => error as Error,
    );
    const remaining = await queryAdmin(
      "SELECT datname FROM pg_database WHERE datname = $1",
      [databaseName],
    );
    expect(failure.message).toContain("Cannot add required column");
    expect(failure.message).toContain("migration_canary");
    expect(failure.message).toContain("[redacted]");
    expect(failure.message).not.toContain(canary);
    expect(remaining.rows).toHaveLength(0);
    expect(livePeers.size).toBe(0);
  });

  async function publicTables(url: string): Promise<string[]> {
    const pool = new Pool({ connectionString: url, max: 1 });
    pool.on("error", () => {});
    try {
      const result = await pool.query<{ table_name: string }>(
        `SELECT table_name FROM information_schema.tables
          WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
          ORDER BY table_name`,
      );
      return result.rows.map((row) => row.table_name);
    } finally {
      await pool.end();
    }
  }

  it("migrates directly when no template cache key is provided", async () => {
    let databaseName = "";
    await withDatabase(
      async (url) => {
        databaseName = new URL(url).pathname.slice(1);
        expect(await publicTables(url)).toEqual([
          "account",
          "session",
          "user",
          "verification",
        ]);
      },
      {
        migrate: (url) => migrateReference(defaultProfile, url),
        retainDatabase: false,
      },
    );
    const remaining = await queryAdmin(
      "SELECT datname FROM pg_database WHERE datname = $1",
      [databaseName],
    );
    expect(remaining.rows).toHaveLength(0);
  });

  it(
    "clears a failed template cache entry so a retry succeeds",
    async () => {
      const key = `isolation-template-failure-${randomBytes(6).toString("hex")}`;
      const failure = await withDatabase(async () => {}, {
        templateKey: key,
        migrate: async () => {
          throw new Error("synthetic template migration failure");
        },
        retainDatabase: false,
      }).then(
        () => {
          throw new Error("expected template migration failure");
        },
        (error: unknown) => error as Error,
      );
      expect(failure.message).toContain("synthetic template migration failure");
      let tables: string[] = [];
      await withDatabase(
        async (url) => {
          tables = await publicTables(url);
        },
        {
          templateKey: key,
          migrate: (url) => migrateReference(defaultProfile, url),
          retainDatabase: false,
        },
      );
      expect(tables).toEqual([
        "account",
        "session",
        "user",
        "verification",
      ]);
    },
    { timeout: 60_000 },
  );

  it(
    "recreates an incomplete deterministic template before reuse",
    async () => {
      const key = `isolation-partial-template-${randomBytes(6).toString("hex")}`;
      const templateName = templateDatabaseName(key, true);
      await queryAdmin(`CREATE DATABASE "${templateName}"`);
      let tables: string[] = [];
      await withDatabase(
        async (url) => {
          tables = await publicTables(url);
        },
        {
          templateKey: key,
          migrate: (url) => migrateReference(defaultProfile, url),
          retainDatabase: false,
        },
      );
      expect(tables).toEqual([
        "account",
        "session",
        "user",
        "verification",
      ]);
      const comment = await queryAdmin<{ comment: string | null }>(
        "SELECT shobj_description(oid, 'pg_database') AS comment FROM pg_database WHERE datname = $1",
        [templateName],
      );
      expect(comment.rows[0]?.comment).toMatch(/^bloody_auth_template_ready:/);
    },
    { timeout: 60_000 },
  );

  it("passes Headers instances and plain headers over private IPC", async () => {
    const fixture = defaultProfile.fixture();
    await withDatabase(async (url) => {
      await migrateReference(defaultProfile, url);
      const peer = await startReference(defaultProfile, url);
      const response = await fetch(
        `${peer.url}${defaultProfile.basePath}/sign-up/email`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            name: fixture.user.name,
            email: fixture.user.email,
            password: fixture.user.password,
          }),
        },
      );
      await response.text();
      expect(response.status).toBe(200);
      const cookie = response.headers.getSetCookie()[0];
      expect(cookie).toBeTruthy();
      const fromHeaders = (await peer.direct("getSession", {
        headers: new Headers({ cookie: cookie! }),
      })) as { user?: { email?: string } } | null;
      const fromPlain = (await peer.direct("getSession", {
        headers: { cookie: cookie! },
      })) as { user?: { email?: string } } | null;
      expect(fromHeaders?.user?.email).toBe(fixture.user.email);
      expect(fromPlain?.user?.email).toBe(fixture.user.email);
    }, { retainDatabase: false });
    expect(livePeers.size).toBe(0);
  });
});
