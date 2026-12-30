import { randomBytes } from "node:crypto";
import { Pool } from "pg";
import { afterAll, expect, it } from "bun:test";
import {
  renderBloodHostConfig,
  startBlood,
  type BloodHostMode,
} from "../harness/blood.js";
import { closeDatabaseFixture, withDatabase } from "../harness/database.js";
import {
  migrateReference,
  startReference,
  type PeerEffectEvent,
} from "../harness/peer.js";
import { pinnedReference } from "../harness/vectors.js";
import { defaultProfile } from "../profiles/default.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

type IdentityWriteResult = {
  userId: string;
  name: string;
  email: string;
  emailVerified: boolean;
  image: string;
  hasImage: boolean;
  createdAt: string;
  updatedAt: string;
  accountRowId: string;
  accountId: string;
  providerId: string;
  accountUserId: string;
  hasPassword: boolean;
  sessionIssued: boolean;
  sessionId: string;
  sessionUserId: string;
  sessionExpiresAt: string;
  sessionCreatedAt: string;
  sessionUpdatedAt: string;
  sessionIpAddress: string;
  sessionUserAgent: string;
  hasSessionToken: boolean;
};

type IdentityFindResult = {
  found: boolean;
  userId: string;
  name: string;
  email: string;
  emailVerified: boolean;
  createdAt: string;
  updatedAt: string;
  accountRowId: string;
  accountId: string;
  providerId: string;
  accountUserId: string;
  accountCreatedAt: string;
  accountUpdatedAt: string;
  hasPassword: boolean;
};

type SessionResult = {
  id: string;
  userId: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  ipAddress: string;
  userAgent: string;
  hasToken: boolean;
};

async function waitForEvents(
  events: PeerEffectEvent[],
  expected: number,
  timeoutMs = 2_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (events.length < expected && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

async function expectRejected(
  promise: Promise<unknown>,
  forbidden: readonly string[],
): Promise<Error> {
  const error = await promise.then(
    () => null,
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(Error);
  const failure = error as Error;
  const text = `${failure.name}: ${failure.message}`;
  for (const value of forbidden) {
    if (value.length > 0) {
      expect(text).not.toContain(value);
    }
  }
  return failure;
}

async function runIdentityWriteScenario(mode: BloodHostMode): Promise<void> {
  await withDatabase(async (url) => {
    await migrateReference(defaultProfile, url);
    const reference = await pinnedReference();
    const peer = await startBlood(mode, defaultProfile, url);
    const events: PeerEffectEvent[] = [];
    const unsubscribe = peer.onEffect((event) => events.push(event));
    const pool = new Pool({ connectionString: url, max: 2 });
    pool.on("error", () => {});

    const suffix = randomBytes(6).toString("hex");
    const password = `synthetic-writes-password-${suffix}`;
    const encoded = await reference.password.hashPassword(password);
    const fixtureId = `user-writes-${suffix}`;
    const email = `writes-${suffix}@example.test`;
    const user = {
      id: fixtureId,
      name: "Synthetic Writes",
      email,
      emailVerified: false,
      image: null,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    };
    const forbidden = [encoded, password, url, defaultProfile.keys.secret];

    const counts = async (): Promise<number[]> => {
      const users = await pool.query<{ n: number }>(
        'SELECT COUNT(*)::int AS n FROM "user" WHERE "email" = $1',
        [email],
      );
      const accounts = await pool.query<{ n: number }>(
        'SELECT COUNT(*)::int AS n FROM "account" WHERE "userId" = $1',
        [fixtureId],
      );
      const sessions = await pool.query<{ n: number }>(
        'SELECT COUNT(*)::int AS n FROM "session" WHERE "userId" = $1',
        [fixtureId],
      );
      return [users.rows[0]!.n, accounts.rows[0]!.n, sessions.rows[0]!.n];
    };

    try {
      // Force the credential insert to fail after the user row is staged. The
      // trigger is a real PostgreSQL failure inside the transaction.
      await pool.query(`
        CREATE OR REPLACE FUNCTION bloody_auth_fail_credential_insert()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF NEW."providerId" = 'credential' THEN
            RAISE EXCEPTION 'synthetic credential insert failure';
          END IF;
          RETURN NEW;
        END
        $$`);
      await pool.query(`
        CREATE TRIGGER bloody_auth_fail_credential_insert
        BEFORE INSERT ON "account"
        FOR EACH ROW EXECUTE FUNCTION bloody_auth_fail_credential_insert()`);
      try {
        await expectRejected(
          peer.direct("identity.create", {
            user,
            encoded,
            hook: "should-not-emit",
          }),
          forbidden,
        );
      } finally {
        await pool.query(
          'DROP TRIGGER IF EXISTS bloody_auth_fail_credential_insert ON "account"',
        );
        await pool.query(
          "DROP FUNCTION IF EXISTS bloody_auth_fail_credential_insert()",
        );
      }
      expect(await counts()).toEqual([0, 0, 0]);
      expect(events).toEqual([]);

      // Force the session insert to fail after user and credential account rows
      // are staged; the whole unit must roll back.
      await pool.query(`
        CREATE OR REPLACE FUNCTION bloody_auth_fail_session_insert()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'synthetic session insert failure';
        END
        $$`);
      await pool.query(`
        CREATE TRIGGER bloody_auth_fail_session_insert
        BEFORE INSERT ON "session"
        FOR EACH ROW EXECUTE FUNCTION bloody_auth_fail_session_insert()`);
      try {
        await expectRejected(
          peer.direct("identity.create", {
            user,
            encoded,
            hook: "should-not-emit",
            session: true,
          }),
          forbidden,
        );
      } finally {
        await pool.query(
          'DROP TRIGGER IF EXISTS bloody_auth_fail_session_insert ON "session"',
        );
        await pool.query(
          "DROP FUNCTION IF EXISTS bloody_auth_fail_session_insert()",
        );
      }
      expect(await counts()).toEqual([0, 0, 0]);
      expect(events).toEqual([]);

      // Veto inside the transaction after rows are staged: rollback all rows
      // and emit no committed effect.
      await expectRejected(
        peer.direct("identity.create", {
          user,
          encoded,
          veto: true,
          hook: "created",
          session: true,
        }),
        forbidden,
      );
      expect(await counts()).toEqual([0, 0, 0]);
      expect(events).toEqual([]);

      // Commit a third attempt with a captured after-create hook and a session.
      const created = (await peer.direct("identity.create", {
        user,
        encoded,
        hook: "created",
        session: true,
        call: {
          remoteAddr: "198.51.100.7",
          userAgent: "synthetic-writes-agent",
        },
      })) as IdentityWriteResult;
      await waitForEvents(events, 1);
      const committedEvents = events
        .filter((event) => event.kind === "hook")
        .map((event) => event.name);
      expect(committedEvents).toEqual(["created"]);
      expect(events).toHaveLength(1);
      expect(events[0]).toMatchObject({ kind: "hook", name: "created" });

      expect(created).toMatchObject({
        userId: fixtureId,
        name: "Synthetic Writes",
        email,
        emailVerified: false,
        hasImage: false,
        accountId: fixtureId,
        providerId: "credential",
        accountUserId: fixtureId,
        hasPassword: true,
        sessionIssued: true,
        sessionUserId: fixtureId,
        sessionIpAddress: "198.51.100.7",
        sessionUserAgent: "synthetic-writes-agent",
        hasSessionToken: true,
      });
      expect(created.accountRowId).not.toBe(created.userId);
      expect(created.sessionId).not.toBe(created.userId);
      const createdText = JSON.stringify(created);
      const eventText = JSON.stringify(events);
      for (const value of forbidden) {
        if (value.length > 0) {
          expect(createdText).not.toContain(value);
          expect(eventText).not.toContain(value);
        }
      }
      expect(createdText).not.toContain('"token"');
      expect(createdText).not.toContain('"password"');
      expect(await counts()).toEqual([1, 1, 1]);

      const userRow = (
        await pool.query<{
          id: string;
          name: string;
          email: string;
          emailVerified: boolean;
          image: string | null;
        }>(
          'SELECT "id", "name", "email", "emailVerified", "image" FROM "user" WHERE "id" = $1',
          [fixtureId],
        )
      ).rows[0]!;
      expect(userRow).toEqual({
        id: fixtureId,
        name: "Synthetic Writes",
        email,
        emailVerified: false,
        image: null,
      });

      const accountRow = (
        await pool.query<{
          id: string;
          accountId: string;
          providerId: string;
          userId: string;
          password: string | null;
        }>(
          'SELECT "id", "accountId", "providerId", "userId", "password" FROM "account" WHERE "userId" = $1',
          [fixtureId],
        )
      ).rows[0]!;
      expect(accountRow).toMatchObject({
        accountId: fixtureId,
        providerId: "credential",
        userId: fixtureId,
      });
      expect(accountRow.id).toBe(created.accountRowId);
      expect(accountRow.password === encoded).toBe(true);

      const sessionRow = (
        await pool.query<{
          id: string;
          token: string;
          userId: string;
          expiresAt: Date;
          createdAt: Date;
          updatedAt: Date;
          ipAddress: string | null;
          userAgent: string | null;
        }>(
          'SELECT "id", "token", "userId", "expiresAt", "createdAt", "updatedAt", "ipAddress", "userAgent" FROM "session" WHERE "userId" = $1',
          [fixtureId],
        )
      ).rows[0]!;
      expect(sessionRow.id).toBe(created.sessionId);
      expect(sessionRow.userId).toBe(fixtureId);
      expect(sessionRow.token).toMatch(/^[A-Za-z0-9]{32}$/);
      expect(sessionRow.ipAddress).toBe("198.51.100.7");
      expect(sessionRow.userAgent).toBe("synthetic-writes-agent");
      expect(
        sessionRow.expiresAt.getTime() - sessionRow.createdAt.getTime(),
      ).toBe(604800 * 1000);
      expect(sessionRow.updatedAt.getTime()).toBe(
        sessionRow.createdAt.getTime(),
      );

      // The stored credential record is readable and verifiable by the pinned
      // Better Auth password implementation.
      expect(
        await reference.password.verifyPassword(
          String(accountRow.password),
          password,
        ),
      ).toBe(true);

      // Exact email lookup returns the user and credential account without
      // exposing password or session token values. No implicit normalization.
      const found = (await peer.direct("identity.find", {
        email,
      })) as IdentityFindResult;
      expect(found).toMatchObject({
        found: true,
        userId: fixtureId,
        name: "Synthetic Writes",
        email,
        emailVerified: false,
        accountId: fixtureId,
        providerId: "credential",
        accountUserId: fixtureId,
        hasPassword: true,
      });
      const foundText = JSON.stringify(found);
      for (const value of [...forbidden, sessionRow.token]) {
        if (value.length > 0) {
          expect(foundText).not.toContain(value);
        }
      }
      expect(foundText).not.toContain('"password"');
      expect(foundText).not.toContain('"token"');
      const upper = (await peer.direct("identity.find", {
        email: email.toUpperCase(),
      })) as IdentityFindResult;
      expect(upper.found).toBe(false);
      const storedEmail = (
        await pool.query<{ email: string }>(
          'SELECT "email" FROM "user" WHERE "id" = $1',
          [fixtureId],
        )
      ).rows[0]!;
      expect(storedEmail.email).toBe(email);

      // A mismatched credential row with an earlier createdAt must be ignored;
      // the lookup selects the row whose accountId matches the user id.
      const extraAccountId = `extra-account-${suffix}`;
      await pool.query(
        `INSERT INTO "account" ("id", "accountId", "providerId", "userId", "password", "createdAt", "updatedAt")
         VALUES ($1, $2, 'credential', $3, $4, now() - interval '1 day', now() - interval '1 day')`,
        [extraAccountId, `wrong-account-${suffix}`, fixtureId, encoded],
      );
      const foundWithMismatch = (await peer.direct("identity.find", {
        email,
      })) as IdentityFindResult;
      expect(foundWithMismatch).toMatchObject({
        found: true,
        userId: fixtureId,
        accountId: fixtureId,
        accountUserId: fixtureId,
        accountRowId: created.accountRowId,
      });
      expect(foundWithMismatch.accountRowId === extraAccountId).toBe(false);

      // Issue a second session directly for the committed user using the
      // configured lifetime and secure token, then reject an unknown user.
      const issued = (await peer.direct("identity.session", {
        userId: fixtureId,
        call: {
          remoteAddr: "203.0.113.9",
          userAgent: "synthetic-session-agent",
        },
      })) as SessionResult;
      expect(issued).toMatchObject({
        userId: fixtureId,
        ipAddress: "203.0.113.9",
        userAgent: "synthetic-session-agent",
        hasToken: true,
      });
      expect(issued.id).not.toBe(created.sessionId);
      const issuedText = JSON.stringify(issued);
      for (const value of [...forbidden, sessionRow.token]) {
        if (value.length > 0) {
          expect(issuedText).not.toContain(value);
        }
      }
      expect(issuedText).not.toContain('"token"');
      expect(
        new Date(issued.expiresAt).getTime() -
          new Date(issued.createdAt).getTime(),
      ).toBe(604800 * 1000);
      const secondSession = (
        await pool.query<{
          token: string;
          expiresAt: Date;
          createdAt: Date;
        }>(
          'SELECT "token", "expiresAt", "createdAt" FROM "session" WHERE "id" = $1',
          [issued.id],
        )
      ).rows[0]!;
      expect(secondSession.token).toMatch(/^[A-Za-z0-9]{32}$/);
      expect(secondSession.token === sessionRow.token).toBe(false);
      expect(
        secondSession.expiresAt.getTime() - secondSession.createdAt.getTime(),
      ).toBe(604800 * 1000);

      await expectRejected(
        peer.direct("identity.session", {
          userId: "user-missing",
          call: {},
        }),
        forbidden,
      );
      const missingSessions = await pool.query<{ n: number }>(
        'SELECT COUNT(*)::int AS n FROM "session" WHERE "userId" = $1',
        ["user-missing"],
      );
      expect(missingSessions.rows[0]!.n).toBe(0);

      // Duplicate email fails cleanly via the database constraint without
      // partial rows or an extra effect.
      const duplicateId = `${fixtureId}-duplicate`;
      await expectRejected(
        peer.direct("identity.create", {
          user: { ...user, id: duplicateId },
          encoded,
          hook: "duplicate",
        }),
        forbidden,
      );
      await waitForEvents(events, 1);
      expect(events).toHaveLength(1);
      const duplicateCounts = await pool.query<{ users: number; accounts: number; sessions: number }>(
        `SELECT
           (SELECT COUNT(*)::int FROM "user" WHERE "email" = $1) AS users,
           (SELECT COUNT(*)::int FROM "account" WHERE "userId" = $2) AS accounts,
           (SELECT COUNT(*)::int FROM "session" WHERE "userId" = $2) AS sessions`,
        [email, duplicateId],
      );
      expect(duplicateCounts.rows[0]).toEqual({
        users: 1,
        accounts: 0,
        sessions: 0,
      });

      // Invalid identity input fails before any write.
      await expectRejected(
        peer.direct("identity.create", {
          user: { ...user, id: "user-invalid", email: "" },
          encoded,
        }),
        forbidden,
      );
      const invalidUsers = await pool.query<{ n: number }>(
        'SELECT COUNT(*)::int AS n FROM "user" WHERE "id" = $1',
        ["user-invalid"],
      );
      expect(invalidUsers.rows[0]!.n).toBe(0);
      expect(events).toHaveLength(1);

      // Private identity operations are never mounted on the public listener.
      const publicProbe = await fetch(`${peer.url}/api/auth/identity/create`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: defaultProfile.origin,
        },
        body: JSON.stringify({}),
      });
      expect(publicProbe.status).toBe(404);
      expect(publicProbe.headers.getSetCookie()).toEqual([]);

      // The pinned reference peer can read the committed credential account
      // and sign in with the original password.
      const referencePeer = await startReference(defaultProfile, url);
      try {
        const signedIn = (await referencePeer.direct("signInEmail", {
          body: { email, password },
        })) as { user?: { id?: string; email?: string } };
        expect(signedIn.user?.id).toBe(fixtureId);
        expect(signedIn.user?.email).toBe(email);
      } finally {
        await referencePeer.close();
      }
    } finally {
      unsubscribe();
      await pool.end();
      await peer.close();
    }
  });
}

it('rolls back identity writes', async () => {
  await runIdentityWriteScenario("embedded");
  await runIdentityWriteScenario("standalone");
}, { timeout: 180_000 });

it("refuses unsupported profile hook effects instead of ignoring them", () => {
  expect(() =>
    renderBloodHostConfig({
      ...defaultProfile,
      effects: {
        hooks: [{ hook: "user.update.after", name: "updated" }] as never,
      },
    }),
  ).toThrow("Blood host does not support profile effects");
});
