import { createHmac } from "node:crypto";
import type { Page } from "playwright";
import { afterAll, expect, it } from "bun:test";
import { createLynxBinding } from "../browser/lynx.js";
import { createReactBinding } from "../browser/react.js";
import { createSolidBinding } from "../browser/solid.js";
import {
  assertSeparateSetCookies,
  createSsrFixture,
  SSR_INTEGRATIONS,
  type SsrIntegrationName,
} from "../browser/ssr.js";
import { createSvelteBinding } from "../browser/svelte.js";
import {
  createVanillaBinding,
  routeBrowser,
  type BindingHarness,
  type BindingName,
} from "../browser/vanilla.js";
import { createVueBinding } from "../browser/vue.js";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import { scenario, type Pair, type Side } from "../harness/pair.js";
import { bindingsProfile } from "../profiles/bindings.js";

afterAll(async () => {
  await closeDatabaseFixture();
});

const BINDING_FACTORIES: ReadonlyArray<{
  name: BindingName;
  create: (
    page: Page,
    profile: Pick<Pair["profile"], "origin" | "basePath">,
  ) => BindingHarness;
}> = [
  { name: "vanilla", create: createVanillaBinding },
  { name: "react", create: createReactBinding },
  { name: "vue", create: createVueBinding },
  { name: "svelte", create: createSvelteBinding },
  { name: "solid", create: createSolidBinding },
  { name: "lynx", create: createLynxBinding },
];

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/=+$/g, "").replace(/\s+/g, "");
  let bits = 0;
  let buffer = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const value = BASE32_ALPHABET.indexOf(ch);
    if (value < 0) {
      throw new Error(`Invalid base32 character: ${ch}`);
    }
    buffer = (buffer << 5) | value;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function totpFromUri(uri: string, timeMs: number = Date.now()): string {
  const parsed = new URL(uri);
  const secret = parsed.searchParams.get("secret");
  if (!secret) throw new Error("totp URI missing secret");
  const digits = Number(parsed.searchParams.get("digits") ?? "6");
  const period = Number(parsed.searchParams.get("period") ?? "30");
  const key = base32Decode(secret);
  const counter = Math.floor(timeMs / 1000 / period);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", key).update(msg).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

function cookieHeaderFromSetCookies(setCookies: readonly string[]): string {
  const map = new Map<string, string>();
  for (const header of setCookies) {
    const pair = header.split(";")[0]?.trim() ?? "";
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    if (value.length === 0 || /max-age=0/i.test(header)) {
      map.delete(name);
    } else {
      map.set(name, value);
    }
  }
  return [...map.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}

async function postJson(
  side: Side,
  origin: string,
  path: string,
  body: object,
  cookie?: string,
): Promise<Response> {
  return await side.request(path, {
    credentials: "omit",
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      ...(cookie ? { cookie } : {}),
    },
    body: JSON.stringify(body),
  });
}

async function getJson(
  side: Side,
  origin: string,
  path: string,
  cookie?: string,
): Promise<Response> {
  return await side.request(path, {
    credentials: "omit",
    method: "GET",
    headers: {
      origin,
      ...(cookie ? { cookie } : {}),
    },
  });
}

async function createUserViaHttp(
  side: Side,
  origin: string,
  user: { name: string; email: string; password: string },
): Promise<{ userId: string; cookie: string }> {
  const res = await postJson(side, origin, "/sign-up/email", user);
  expect(res.status).toBe(200);
  const body = (await res.json()) as { user: { id: string } };
  const cookie = cookieHeaderFromSetCookies(res.headers.getSetCookie());
  expect(cookie).toContain("better-auth.session_token=");
  return { userId: body.user.id, cookie };
}

async function createOrganizationViaHttp(
  side: Side,
  origin: string,
  cookie: string,
  input: { name: string; slug: string },
): Promise<{ id: string; name: string; slug: string }> {
  const res = await postJson(
    side,
    origin,
    "/organization/create",
    input,
    cookie,
  );
  expect(res.status).toBe(200);
  const body = (await res.json()) as { id: string; name: string; slug: string };
  expect(typeof body.id).toBe("string");
  return body;
}

async function getMemberIdForUser(
  side: Side,
  origin: string,
  cookie: string,
  organizationId: string,
  userId: string,
): Promise<string> {
  const res = await getJson(
    side,
    origin,
    `/organization/list-members?organizationId=${encodeURIComponent(organizationId)}`,
    cookie,
  );
  expect(res.status).toBe(200);
  const body = (await res.json()) as {
    members: Array<{ id: string; userId: string; role: string }>;
  };
  const found = body.members.find((m) => m.userId === userId);
  if (!found) {
    throw new Error(`Member ${userId} not found in org ${organizationId}`);
  }
  return found.id;
}

async function resetBrowserContext(s: Pair): Promise<void> {
  await s.page.context().clearCookies();
  await s.page.evaluate(() => {
    try {
      localStorage.clear();
    } catch {}
  });
}

scenario("reactive session", async (s) => {
  const origin = s.profile.origin;
  const memberFixture = s.profile.fixture();
  const coOwnerFixture = s.profile.fixture();

  // Seed two users and two organizations via HTTP/direct on s.a so all 6 bindings
  // can exercise the exact cross-host reactive flow cleanly.
  const memberUser = await createUserViaHttp(s.a, origin, memberFixture.user);
  const coOwnerUser = await createUserViaHttp(s.a, origin, coOwnerFixture.user);

  const orgAlpha = await createOrganizationViaHttp(
    s.a,
    origin,
    memberUser.cookie,
    { name: "Alpha Org", slug: `alpha-${memberUser.userId.slice(0, 8)}` },
  );
  const orgTarget = await createOrganizationViaHttp(
    s.a,
    origin,
    coOwnerUser.cookie,
    { name: "Target Org", slug: `target-${coOwnerUser.userId.slice(0, 8)}` },
  );
  // Add memberUser as co-owner of orgTarget so memberUser can switch into orgTarget
  // and update their own role from "owner" -> "admin" directly through each client binding.
  await s.a.direct("organization.facade.addMember", {
    body: {
      organizationId: orgTarget.id,
      userId: memberUser.userId,
      role: "owner",
    },
  });
  const targetMemberId = await getMemberIdForUser(
    s.a,
    origin,
    coOwnerUser.cookie,
    orgTarget.id,
    memberUser.userId,
  );

  const target = orgTarget.id;
  const expectedRole = "admin";

  for (const factory of BINDING_FACTORIES) {
    // Ensure memberUser starts as "owner" in orgTarget for every binding iteration.
    const resetRoleRes = await postJson(
      s.a,
      origin,
      "/organization/update-member-role",
      {
        organizationId: target,
        memberId: targetMemberId,
        role: "owner",
      },
      coOwnerUser.cookie,
    );
    expect(resetRoleRes.status).toBe(200);

    await resetBrowserContext(s);

    // 1. Authenticate on s.a through the real framework binding.
    await routeBrowser(s, s.a);
    const binding = factory.create(s.page, s.profile);
    await binding.mount();

    const initial = await binding.waitFor((st) => !st.pending, {
      description: `${factory.name}: initial unauthenticated settle`,
    });
    expect(initial.binding).toBe(factory.name);
    expect(initial.user).toBeNull();
    expect(initial.renderCount).toBeGreaterThan(0);

    const beforeSignIn = s.requests.length;
    const signInResult = await binding.signIn({
      email: memberFixture.user.email,
      password: memberFixture.user.password,
    });
    expect(signInResult.error).toBeNull();

    const afterSignIn = await binding.waitFor(
      (st) => !st.pending && st.user?.email === memberFixture.user.email,
      { description: `${factory.name}: reactive sign-in on s.a` },
    );
    expect(afterSignIn.user?.id).toBe(memberUser.userId);
    expect(
      s.requests
        .slice(beforeSignIn)
        .some((req) => req.side === "a" && req.path.endsWith("/sign-in/email")),
    ).toBe(true);

    // Set Alpha Org active first on s.a to verify transition to target on s.b.
    const setAlphaRes = await binding.switchOrganization(orgAlpha.id);
    expect(setAlphaRes.error).toBeNull();
    const onAlpha = await binding.waitFor(
      (st) =>
        !st.pending &&
        st.organizationId === orgAlpha.id &&
        st.activeOrganization?.id === orgAlpha.id &&
        st.role === "owner",
      { description: `${factory.name}: active alpha org on s.a` },
    );
    expect(onAlpha.organizationId).toBe(orgAlpha.id);

    // 2. Switch organizations on s.b.
    await routeBrowser(s, s.b);
    const beforeSwitch = s.requests.length;
    const switchRes = await binding.switchOrganization(target);
    expect(switchRes.error).toBeNull();

    const afterSwitch = await binding.waitFor(
      (st) =>
        !st.pending &&
        st.organizationId === target &&
        st.activeOrganization?.id === target &&
        st.role === "owner",
      { description: `${factory.name}: reactive organization switch on s.b` },
    );
    expect(afterSwitch.organizationId).toBe(target);
    expect(afterSwitch.activeOrganization?.id).toBe(target);
    expect(
      s.requests
        .slice(beforeSwitch)
        .some(
          (req) =>
            req.side === "b" && req.path.endsWith("/organization/set-active"),
        ),
    ).toBe(true);

    // 3. Change member role on s.b and verify reactive role update.
    const roleRes = await binding.updateMemberRole({
      organizationId: target,
      memberId: targetMemberId,
      role: expectedRole,
    });
    expect(roleRes.error).toBeNull();

    const afterChange = await binding.waitFor(
      (st) => !st.pending && st.role === expectedRole,
      { description: `${factory.name}: reactive role update to ${expectedRole}` },
    );
    expect(afterChange.role).toBe(expectedRole);

    // 4. Sign out in a second tab (same browser context) and assert the first tab
    //    reactively clears its session via BroadcastChannel / storage event.
    const secondPage = await s.page.context().newPage();
    try {
      const secondBinding = createVanillaBinding(secondPage, s.profile);
      await secondBinding.mount();
      const secondSignedIn = await secondBinding.waitFor(
        (st) => !st.pending && st.user?.id === memberUser.userId,
        { description: `${factory.name}: second tab sees shared session` },
      );
      expect(secondSignedIn.user?.id).toBe(memberUser.userId);

      const secondSignOut = await secondBinding.signOut();
      expect(secondSignOut.error).toBeNull();
      await secondBinding.unmount();
    } finally {
      await secondPage.close();
    }

    const afterLogout = await binding.waitFor(
      (st) => !st.pending && st.user === null,
      {
        timeoutMs: 15_000,
        description: `${factory.name}: first tab clears session after second-tab sign-out`,
      },
    );
    expect(afterLogout.user).toBeNull();
    expect(afterLogout.organizationId).toBeNull();
    expect(afterLogout.role).toBeNull();

    await binding.unmount();
  }
});

scenario(
  "handles redirects, pending two-factor, invalid credentials and cross-host refetch",
  async (s) => {
    const origin = s.profile.origin;
    const regularFixture = s.profile.fixture();
    const mfaFixture = s.profile.fixture();

    // Seed regular user and 2FA-enabled user.
    const regularUser = await createUserViaHttp(s.a, origin, regularFixture.user);
    const mfaUser = await createUserViaHttp(s.a, origin, mfaFixture.user);

    const enableRes = await postJson(
      s.a,
      origin,
      "/two-factor/enable",
      { password: mfaFixture.user.password },
      mfaUser.cookie,
    );
    expect(enableRes.status).toBe(200);
    const enableBody = (await enableRes.json()) as {
      totpURI: string;
      backupCodes: string[];
    };
    const confirmRes = await postJson(
      s.a,
      origin,
      "/two-factor/verify-totp",
      { code: totpFromUri(enableBody.totpURI) },
      mfaUser.cookie,
    );
    expect(confirmRes.status).toBe(200);

    // A. Invalid credentials error code propagation into reactive ClientState.errorCode
    //    across all 6 bindings (including Lynx).
    for (const factory of BINDING_FACTORIES) {
      await resetBrowserContext(s);
      await routeBrowser(s, s.a);
      const binding = factory.create(s.page, s.profile);
      await binding.mount();
      await binding.waitFor((st) => !st.pending);

      const badSignIn = await binding.signIn({
        email: regularFixture.user.email,
        password: "WrongPassword-9999!",
      });
      expect(badSignIn.error).not.toBeNull();
      expect(badSignIn.error?.code).toBe("INVALID_EMAIL_OR_PASSWORD");

      const errState = await binding.snapshot();
      expect(errState.user).toBeNull();
      expect(errState.errorCode).toBe("INVALID_EMAIL_OR_PASSWORD");

      await binding.unmount();
    }

    // B. Pending two-factor sign-in (twoFactorRedirect -> verifyTotp across s.a -> s.b)
    //    exercised across React, Vue, Svelte, Solid, Vanilla, and Lynx.
    for (const factory of BINDING_FACTORIES) {
      await resetBrowserContext(s);
      await routeBrowser(s, s.a);
      const binding = factory.create(s.page, s.profile);
      await binding.mount();
      await binding.waitFor((st) => !st.pending);

      const challenge = await binding.signIn({
        email: mfaFixture.user.email,
        password: mfaFixture.user.password,
      });
      expect(challenge.error).toBeNull();

      const pendingMfa = await binding.waitFor(
        (st) => !st.pending && st.twoFactorPending === true && st.user === null,
        { description: `${factory.name}: pending twoFactorRedirect state` },
      );
      expect(pendingMfa.user).toBeNull();
      expect(pendingMfa.twoFactorPending).toBe(true);
      expect(pendingMfa.twoFactorMethods.length).toBeGreaterThan(0);

      // Complete 2FA challenge against s.b to verify cross-host two_factor cookie interop.
      await routeBrowser(s, s.b);
      const verified = await binding.verifyTwoFactor({
        code: totpFromUri(enableBody.totpURI),
      });
      expect(verified.error).toBeNull();

      const authenticated = await binding.waitFor(
        (st) =>
          !st.pending &&
          st.twoFactorPending === false &&
          st.user?.id === mfaUser.userId,
        { description: `${factory.name}: authenticated after verifyTotp on s.b` },
      );
      expect(authenticated.user?.email).toBe(mfaFixture.user.email);
      expect(authenticated.errorCode).toBeNull();

      await binding.unmount();
    }

    // C. Redirect handling via callbackURL (redirectPlugin navigates browser window).
    await resetBrowserContext(s);
    await routeBrowser(s, s.a);
    const redirectTarget = `${origin}/__bloody_redirect__/after-signin`;
    const reactBinding = createReactBinding(s.page, s.profile);
    await reactBinding.mount();
    await reactBinding.waitFor((st) => !st.pending);

    const navigationPromise = s.page.waitForURL(redirectTarget, {
      timeout: 15_000,
    });
    const redirectSignIn = await reactBinding.signIn({
      email: regularFixture.user.email,
      password: regularFixture.user.password,
      callbackURL: redirectTarget,
    });
    expect(redirectSignIn.error).toBeNull();
    await navigationPromise;
    expect(s.page.url()).toBe(redirectTarget);
    const redirectCookies = await s.page.context().cookies(origin);
    expect(
      redirectCookies.some(
        (cookie) =>
          cookie.name === "better-auth.session_token" && cookie.value.length > 0,
      ),
    ).toBe(true);

    // D. Hydration and refetch timing across backend switches (s.a -> s.b).
    //    Reset browser state and establish a fresh session cleanly so this
    //    step is completely self-contained and independent of Step C.
    await resetBrowserContext(s);
    const hydrationSignInRes = await postJson(s.a, origin, "/sign-in/email", {
      email: regularFixture.user.email,
      password: regularFixture.user.password,
    });
    expect(hydrationSignInRes.status).toBe(200);
    const hydrationSetCookies = hydrationSignInRes.headers.getSetCookie();
    const hydrationCookieHeader =
      cookieHeaderFromSetCookies(hydrationSetCookies);
    await s.page.context().addCookies(
      hydrationSetCookies.map((raw) => {
        const pair = raw.split(";")[0] ?? "";
        const eq = pair.indexOf("=");
        return {
          name: pair.slice(0, eq).trim(),
          value: pair.slice(eq + 1).trim(),
          url: origin,
          httpOnly: /;\s*httponly\b/i.test(raw),
        };
      }),
    );

    await routeBrowser(s, s.b);
    const ssrSessionRes = await getJson(
      s.b,
      origin,
      "/get-session",
      hydrationCookieHeader,
    );
    expect(ssrSessionRes.status).toBe(200);
    const ssrSession = (await ssrSessionRes.json()) as {
      user: { id: string; email: string; name: string };
      session: { id: string; token: string };
    };
    expect(ssrSession.user.id).toBe(regularUser.userId);

    const hydratedBinding = createReactBinding(s.page, s.profile);
    await hydratedBinding.mount({ initialSession: ssrSession });
    const immediateHydrated = await hydratedBinding.snapshot();
    expect(immediateHydrated.user?.id).toBe(regularUser.userId);

    // Switch back to s.a and refetch after server-side user name update.
    await routeBrowser(s, s.a);
    const updatedName = "Hydrated Refetched Name";
    const updateRes = await postJson(
      s.b,
      origin,
      "/update-user",
      { name: updatedName },
      hydrationCookieHeader,
    );
    expect(updateRes.status).toBe(200);

    await hydratedBinding.refetch();
    const afterRefetch = await hydratedBinding.waitFor(
      (st) => !st.pending && st.user?.name === updatedName,
      { description: "hydrated client picks up cross-host mutation on refetch" },
    );
    expect(afterRefetch.user?.name).toBe(updatedName);
    await hydratedBinding.unmount();
  },
);

scenario(
  "all six SSR integrations preserve repeated Set-Cookie headers and hydrate across hosts",
  async (s) => {
    const origin = s.profile.origin;
    const fixture = s.profile.fixture();
    const seeded = await createUserViaHttp(s.a, origin, fixture.user);

    const cookieForwardingIntegrations = new Set<SsrIntegrationName>([
      "next-js",
      "svelte-kit",
      "tanstack-start",
      "tanstack-start-solid",
    ]);

    for (const integration of SSR_INTEGRATIONS) {
      const ssr = await createSsrFixture(integration as SsrIntegrationName, s);
      try {
        // 1. Sign in with rememberMe: false through the SSR integration hitting s.a.
        //    With cookieCache enabled + rememberMe: false, the backend emits THREE
        //    simultaneous Set-Cookie headers: session_token, session_data, dont_remember.
        ssr.route(s.a);
        const signInRes = await ssr.dispatchAuth({
          method: "POST",
          path: "/sign-in/email",
          headers: {
            "content-type": "application/json",
            origin,
          },
          body: JSON.stringify({
            email: fixture.user.email,
            password: fixture.user.password,
            rememberMe: false,
          }),
        });
        expect(signInRes.status).toBe(200);
        assertSeparateSetCookies(signInRes.setCookies, [
          "better-auth.session_token",
          "better-auth.session_data",
          "better-auth.dont_remember",
        ]);
        if (cookieForwardingIntegrations.has(integration)) {
          expect(signInRes.forwardedCookies).toBeDefined();
          const expectedOrder = signInRes.setCookies.map(
            (header) => header.split("=")[0]?.trim() ?? "",
          );
          expect(signInRes.forwardedCookies!.map((c) => c.name)).toEqual(
            expectedOrder,
          );
          for (const forwarded of signInRes.forwardedCookies!) {
            expect(forwarded.value.length).toBeGreaterThan(0);
            expect(forwarded.options.httpOnly).toBe(true);
            expect(forwarded.options.path).toBe("/");
            expect(String(forwarded.options.sameSite).toLowerCase()).toBe("lax");
          }
        }

        const requestCookie = cookieHeaderFromSetCookies(signInRes.setCookies);
        expect(requestCookie).toContain("better-auth.session_token=");
        expect(requestCookie).toContain("better-auth.session_data=");
        expect(requestCookie).toContain("better-auth.dont_remember=");

        // 2. Render SSR page on s.b using incoming request cookies from s.a sign-in.
        ssr.route(s.b);
        const rendered = await ssr.renderPage(requestCookie);
        expect(rendered.status).toBe(200);
        expect(rendered.session).not.toBeNull();
        expect(rendered.session?.user.id).toBe(seeded.userId);
        expect(rendered.session?.user.email).toBe(fixture.user.email);
        expect(rendered.html).toContain(fixture.user.email);
        expect(rendered.html).toContain(`data-ssr="${integration}"`);

        // 3. Hydrate a real browser client with the SSR payload and verify refetch
        //    against s.a stays in sync with the SSR-rendered session.
        await resetBrowserContext(s);
        await s.page.context().addCookies(
          signInRes.setCookies.map((raw) => {
            const pair = raw.split(";")[0] ?? "";
            const eq = pair.indexOf("=");
            return {
              name: pair.slice(0, eq).trim(),
              value: pair.slice(eq + 1).trim(),
              url: origin,
              httpOnly: /;\s*httponly\b/i.test(raw),
            };
          }),
        );
        await routeBrowser(s, s.a);
        const clientBinding =
          integration === "svelte-kit"
            ? createSvelteBinding(s.page, s.profile)
            : integration === "solid-start" ||
                integration === "tanstack-start-solid"
              ? createSolidBinding(s.page, s.profile)
              : integration === "next-js" || integration === "tanstack-start"
                ? createReactBinding(s.page, s.profile)
                : createVanillaBinding(s.page, s.profile);
        await clientBinding.mount({ initialSession: rendered.session });
        const hydrated = await clientBinding.snapshot();
        expect(hydrated.user?.id).toBe(seeded.userId);
        await clientBinding.refetch();
        const synced = await clientBinding.waitFor(
          (st) => !st.pending && st.user?.id === seeded.userId,
          { description: `${integration}: client stays in sync after refetch` },
        );
        expect(synced.user?.email).toBe(fixture.user.email);
        if (integration === "svelte-kit") {
          const svelteDomUser = await s.page
            .locator("[data-svelte-user]")
            .getAttribute("data-svelte-user");
          expect(svelteDomUser).toBe(fixture.user.email);
        }
        await clientBinding.unmount();

        // 4. Sign out through the SSR integration hitting s.b and prove all three
        //    cookie-clearing Set-Cookie headers are forwarded separately without combining.
        ssr.route(s.b);
        const signOutRes = await ssr.dispatchAuth({
          method: "POST",
          path: "/sign-out",
          headers: {
            "content-type": "application/json",
            origin,
            cookie: requestCookie,
          },
          body: "{}",
        });
        expect(signOutRes.status).toBe(200);
        assertSeparateSetCookies(signOutRes.setCookies, [
          "better-auth.session_token",
          "better-auth.session_data",
          "better-auth.dont_remember",
        ]);
        for (const cookie of signOutRes.setCookies) {
          expect(cookie.toLowerCase()).toContain("max-age=0");
        }
        if (cookieForwardingIntegrations.has(integration)) {
          expect(signOutRes.forwardedCookies).toBeDefined();
          const expectedSignOutOrder = signOutRes.setCookies.map(
            (header) => header.split("=")[0]?.trim() ?? "",
          );
          expect(signOutRes.forwardedCookies!.map((c) => c.name)).toEqual(
            expectedSignOutOrder,
          );
          for (const forwarded of signOutRes.forwardedCookies!) {
            expect(forwarded.options.maxAge).toBe(0);
          }
        }

        // 5. After sign-out, applying the cleared cookies or bypassing cookie cache
        //    returns null session on s.a, proving cross-host session revocation.
        const afterSignOutCookie = cookieHeaderFromSetCookies([
          ...signInRes.setCookies,
          ...signOutRes.setCookies,
        ]);
        expect(afterSignOutCookie).toBe("");
        ssr.route(s.a);
        const afterLogoutRender = await ssr.renderPage(afterSignOutCookie);
        expect(afterLogoutRender.status).toBe(200);
        expect(afterLogoutRender.session).toBeNull();
        const authoritativeReplay = await ssr.renderPage(requestCookie, {
          disableCookieCache: true,
        });
        expect(authoritativeReplay.status).toBe(200);
        expect(authoritativeReplay.session).toBeNull();
      } finally {
        await ssr.close();
      }
    }
  },
);

it("renders bindings profile Blood host TOML with max_header_bytes = 8192", () => {
  const toml = renderBloodHostConfig(bindingsProfile);
  expect(toml).toContain("max_header_bytes = 8192");
  expect(toml).toContain("session_cache = true");
  expect(toml).toContain("[auth.organization]");
  expect(toml).toContain("[auth.two_factor]");
});

it("rejects comma-combined Set-Cookie headers in SSR cookie assertions", () => {
  expect(() =>
    assertSeparateSetCookies(
      [
        "better-auth.session_token=tok1; Path=/; HttpOnly, better-auth.session_data=dat1; Path=/; HttpOnly",
      ],
      ["better-auth.session_token", "better-auth.session_data"],
    ),
  ).toThrow(/Missing expected Set-Cookie|illegally comma-combined/i);
  expect(() =>
    assertSeparateSetCookies(
      [
        "better-auth.session_token=tok1; Path=/; HttpOnly, better-auth.session_data=dat1; Path=/; HttpOnly",
        "better-auth.session_data=dat1; Path=/; HttpOnly",
      ],
      ["better-auth.session_token", "better-auth.session_data"],
    ),
  ).toThrow(/illegally comma-combined/i);
});
