import { afterAll, describe, expect, it } from "vitest";
import {
  closeDatabaseFixture,
  queryAdmin,
  withDatabase,
} from "../harness/database.js";
import {
  livePeers,
  migrateReference,
  startReference,
} from "../harness/peer.js";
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
    }).then(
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
    });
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
});
