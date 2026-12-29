import { randomBytes } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build, type BuildOptions, type Plugin } from "esbuild";
import type { BrowserContext, Cookie, Page } from "playwright";
import { loadSdkBundle, type Pair, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";
import { resolveCompatSdkEntry } from "../harness/reference.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export type VanillaSdkError = {
  message: string;
  status: number | null;
};

export type VanillaResult<T> = {
  data: T | null;
  error: VanillaSdkError | null;
};

export type VanillaUser = {
  id: string;
  name: string;
  email: string;
  emailVerified?: boolean;
  image?: string | null;
  createdAt?: string;
  updatedAt?: string;
};

export type VanillaSignUpData = {
  token: string | null;
  user: VanillaUser;
};

export type VanillaSignInData = {
  redirect: boolean;
  token: string;
  url?: string;
  user: VanillaUser;
};

export type VanillaSession = {
  id: string;
  token: string;
  expiresAt: string | Date;
  createdAt?: string | Date;
  updatedAt: string | Date;
  userId: string;
};

export type VanillaSessionData = {
  session: VanillaSession;
  user: VanillaUser;
} | null;

export type VanillaSignOutData = {
  success: boolean;
};

export type VanillaCredentials = {
  email: string;
  password: string;
  rememberMe?: boolean;
};

export type VanillaAction =
  | {
      kind: "signUp";
      user: { name: string; email: string; password: string };
    }
  | { kind: "signIn"; credentials: VanillaCredentials }
  | { kind: "getSession" }
  | { kind: "signOut" };

export type BrowserBindingProfile = Pick<Profile, "origin" | "basePath">;

export type VanillaContext = {
  context: BrowserContext;
  page: Page;
  close(): Promise<void>;
};

export type BindingName =
  | "vanilla"
  | "react"
  | "vue"
  | "svelte"
  | "solid"
  | "lynx";

export type ClientUser = {
  id: string;
  email: string;
  name: string;
  twoFactorEnabled?: boolean | null;
};

export type ClientOrganization = {
  id: string;
  name: string;
  slug: string;
};

export type ClientState = {
  binding: BindingName;
  user: ClientUser | null;
  activeOrganization: ClientOrganization | null;
  organizationId: string | null;
  role: string | null;
  pending: boolean;
  twoFactorPending: boolean;
  twoFactorMethods: string[];
  errorCode: string | null;
  redirectUrl: string | null;
  renderCount: number;
};

export type ClientActionError = {
  code: string | null;
  message: string;
  status: number | null;
};

export type ClientActionResult<T = unknown> = {
  data: T | null;
  error: ClientActionError | null;
};

export type BindingMountOptions = {
  initialSession?: unknown | null;
  twoFactorPage?: string;
};

export type BindingHarness = {
  readonly name: BindingName;
  readonly page: Page;
  mount(options?: BindingMountOptions): Promise<void>;
  snapshot(): Promise<ClientState>;
  waitFor(
    predicate: (state: ClientState) => boolean,
    options?: { timeoutMs?: number; description?: string },
  ): Promise<ClientState>;
  signIn(credentials: {
    email: string;
    password: string;
    rememberMe?: boolean;
    callbackURL?: string;
  }): Promise<ClientActionResult>;
  switchOrganization(organizationId: string): Promise<ClientActionResult>;
  updateMemberRole(input: {
    memberId: string;
    role: string;
    organizationId?: string;
  }): Promise<ClientActionResult>;
  refetch(): Promise<void>;
  signOut(): Promise<ClientActionResult>;
  verifyTwoFactor(input: {
    code: string;
    trustDevice?: boolean;
  }): Promise<ClientActionResult>;
  unmount(): Promise<void>;
};

const HARNESS_PATH = "/__bloody_harness__";
const REDIRECT_PREFIX = "/__bloody_redirect__";

async function vanillaCall<T>(
  page: Page,
  profile: BrowserBindingProfile,
  action: VanillaAction,
): Promise<VanillaResult<T>> {
  return (await page.evaluate(
    async ({ action, origin, basePath }) => {
      const sdk = (
        globalThis as unknown as {
          BetterAuthCompat?: {
            createAuthClient(options: {
              baseURL: string;
              basePath: string;
            }): {
              signUp: {
                email(input: object): Promise<{
                  data?: unknown;
                  error?: unknown;
                }>;
              };
              signIn: {
                email(input: object): Promise<{
                  data?: unknown;
                  error?: unknown;
                }>;
              };
              signOut(): Promise<{ data?: unknown; error?: unknown }>;
              getSession(): Promise<{ data?: unknown; error?: unknown }>;
            };
          };
        }
      ).BetterAuthCompat;
      if (!sdk || typeof sdk.createAuthClient !== "function") {
        throw new Error("SDK browser bundle is unavailable");
      }
      const client = sdk.createAuthClient({ baseURL: origin, basePath });
      let result: { data?: unknown; error?: unknown };
      if (action.kind === "signUp") {
        result = await client.signUp.email(action.user);
      } else if (action.kind === "signIn") {
        result = await client.signIn.email(action.credentials);
      } else if (action.kind === "signOut") {
        result = await client.signOut();
      } else {
        result = await client.getSession();
      }
      const rawError = result?.error;
      let error: { message: string; status: number | null } | null = null;
      if (rawError) {
        const record = rawError as { message?: unknown; status?: unknown };
        error = {
          message:
            typeof record.message === "string"
              ? record.message
              : "SDK request failed",
          status: typeof record.status === "number" ? record.status : null,
        };
      }
      return { data: result?.data ?? null, error };
    },
    { action, origin: profile.origin, basePath: profile.basePath },
  )) as VanillaResult<T>;
}

/// Register through the unmodified bundled SDK in the real browser page.
export function vanillaSignUp(
  page: Page,
  profile: BrowserBindingProfile,
  user: { name: string; email: string; password: string },
): Promise<VanillaResult<VanillaSignUpData>> {
  return vanillaCall<VanillaSignUpData>(page, profile, {
    kind: "signUp",
    user,
  });
}

/// Sign in through the unmodified bundled SDK in the real browser page.
export function vanillaSignIn(
  page: Page,
  profile: BrowserBindingProfile,
  credentials: VanillaCredentials,
): Promise<VanillaResult<VanillaSignInData>> {
  return vanillaCall<VanillaSignInData>(page, profile, {
    kind: "signIn",
    credentials,
  });
}

/// Read the current session through the unmodified bundled SDK.
export function vanillaGetSession(
  page: Page,
  profile: BrowserBindingProfile,
): Promise<VanillaResult<VanillaSessionData>> {
  return vanillaCall<VanillaSessionData>(page, profile, {
    kind: "getSession",
  });
}

/// Sign out through the unmodified bundled SDK.
export function vanillaSignOut(
  page: Page,
  profile: BrowserBindingProfile,
): Promise<VanillaResult<VanillaSignOutData>> {
  return vanillaCall<VanillaSignOutData>(page, profile, { kind: "signOut" });
}

/// Select the next backend for real browser traffic through the pair route.
export async function routeBrowser(pair: Pair, side: Side): Promise<void> {
  await pair.route(side);
}

/// Copy the browser cookies for one origin without interpreting their values.
export async function snapshotCookies(
  page: Page,
  origin: string,
): Promise<Cookie[]> {
  return structuredClone(await page.context().cookies(origin));
}

/// Restore previously snapshotted cookies into a browser context.
export async function restoreCookies(
  context: BrowserContext,
  cookies: readonly Cookie[],
): Promise<void> {
  if (cookies.length === 0) return;
  await context.addCookies(cookies.map((cookie) => ({ ...cookie })));
}

/// Open an independent browser context with optional restored cookies and the
/// same bundled SDK available on the pair page.
export async function openVanillaContext(
  page: Page,
  profile: BrowserBindingProfile,
  cookies: readonly Cookie[] = [],
): Promise<VanillaContext> {
  const browser = page.context().browser();
  if (!browser) {
    throw new Error("Browser is unavailable for a new context");
  }
  const context = await browser.newContext();
  try {
    await restoreCookies(context, cookies);
    const contextPage = await context.newPage();
    const cdp = await context.newCDPSession(contextPage);
    await cdp.send("Network.setCacheDisabled", { cacheDisabled: true });
    await contextPage.route(`${profile.origin}${HARNESS_PATH}`, (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/html",
        body: "<!doctype html><html><body></body></html>",
      }),
    );
    await contextPage.goto(`${profile.origin}${HARNESS_PATH}`);
    await contextPage.addScriptTag({ content: await loadSdkBundle() });
    return {
      context,
      page: contextPage,
      async close() {
        await context.close();
      },
    };
  } catch (error) {
    await context.close().catch(() => {});
    throw error;
  }
}

/// Shared browser-side runtime bridge embedded in each framework binding bundle.
export const BINDING_BRIDGE_RUNTIME = `
function extractActionError(rawError) {
  if (!rawError) return null;
  const record = typeof rawError === "object" ? rawError : { message: String(rawError) };
  const code =
    typeof record.code === "string" && record.code.length > 0
      ? record.code
      : typeof record.error === "string" && record.error.length > 0
        ? record.error
        : null;
  const message =
    typeof record.message === "string" && record.message.length > 0
      ? record.message
      : code ?? "SDK request failed";
  const status = typeof record.status === "number" ? record.status : null;
  return { code, message, status };
}

function projectClientState(bindingName, sessionVal, activeOrgVal, activeRoleVal, meta) {
  const sessionData = sessionVal && sessionVal.data ? sessionVal.data : null;
  const rawUser = sessionData && sessionData.user ? sessionData.user : null;
  const signedIn = rawUser !== null;
  const user = signedIn
    ? {
        id: String(rawUser.id),
        email: String(rawUser.email),
        name: String(rawUser.name ?? ""),
        twoFactorEnabled:
          typeof rawUser.twoFactorEnabled === "boolean"
            ? rawUser.twoFactorEnabled
            : null,
      }
    : null;
  const rawOrg = signedIn && activeOrgVal && activeOrgVal.data ? activeOrgVal.data : null;
  const activeOrganization =
    rawOrg && typeof rawOrg.id === "string"
      ? {
          id: String(rawOrg.id),
          name: String(rawOrg.name ?? ""),
          slug: String(rawOrg.slug ?? ""),
        }
      : null;
  const sessionOrgId =
    signedIn &&
    sessionData &&
    sessionData.session &&
    typeof sessionData.session.activeOrganizationId === "string"
      ? sessionData.session.activeOrganizationId
      : null;
  const organizationId = activeOrganization ? activeOrganization.id : sessionOrgId;
  const role =
    signedIn && activeRoleVal && activeRoleVal.data && typeof activeRoleVal.data.role === "string"
      ? activeRoleVal.data.role
      : null;
  const pending = Boolean(
    (sessionVal && (sessionVal.isPending || sessionVal.isRefetching)) ||
      (signedIn &&
        ((activeOrgVal && (activeOrgVal.isPending || activeOrgVal.isRefetching)) ||
          (activeRoleVal && (activeRoleVal.isPending || activeRoleVal.isRefetching)))),
  );
  const sessionErrorCode =
    sessionVal && sessionVal.error ? extractActionError(sessionVal.error).code : null;
  return {
    binding: bindingName,
    user,
    activeOrganization,
    organizationId,
    role,
    pending,
    twoFactorPending: Boolean(meta.twoFactorPending),
    twoFactorMethods: Array.isArray(meta.twoFactorMethods)
      ? meta.twoFactorMethods.map((m) => String(m))
      : [],
    errorCode: meta.errorCode ?? sessionErrorCode ?? null,
    redirectUrl: meta.redirectUrl ?? null,
    renderCount: meta.renderCount,
  };
}

function createBindingController(bindingName, createAuthClient, organizationClient, twoFactorClient, options) {
  const meta = {
    twoFactorPending: false,
    twoFactorMethods: [],
    errorCode: null,
    redirectUrl: null,
    renderCount: 0,
  };
  let lastSession = null;
  let lastOrg = null;
  let lastRole = null;

  const publish = () => {
    const state = projectClientState(bindingName, lastSession, lastOrg, lastRole, meta);
    globalThis.__bloodyBindingState = state;
    const root = globalThis.document?.getElementById("bloody-binding-root");
    if (root) {
      root.setAttribute("data-binding", bindingName);
      root.setAttribute("data-user", state.user ? state.user.email : "");
      root.setAttribute("data-org", state.organizationId ?? "");
      root.setAttribute("data-role", state.role ?? "");
      root.setAttribute("data-error", state.errorCode ?? "");
      root.setAttribute("data-renders", String(state.renderCount));
    }
    return state;
  };

  const client = createAuthClient({
    baseURL: options.origin,
    basePath: options.basePath,
    plugins: [
      organizationClient(),
      twoFactorClient({
        ...(options.twoFactorPage ? { twoFactorPage: options.twoFactorPage } : {}),
        onTwoFactorRedirect(ctx) {
          meta.twoFactorPending = true;
          meta.twoFactorMethods =
            ctx && Array.isArray(ctx.twoFactorMethods)
              ? ctx.twoFactorMethods.map((m) => String(m))
              : ["totp"];
          meta.errorCode = null;
          publish();
        },
      }),
    ],
  });

  if (options.initialSession !== undefined && options.initialSession !== null) {
    client.hydrateSession(options.initialSession);
  }

  const updateFromFramework = (sessionVal, activeOrgVal, activeRoleVal) => {
    lastSession = sessionVal;
    lastOrg = activeOrgVal;
    lastRole = activeRoleVal;
    meta.renderCount += 1;
    return publish();
  };

  const actions = {
    async signIn(credentials) {
      meta.errorCode = null;
      meta.redirectUrl = null;
      const res = await client.signIn.email(credentials);
      const error = extractActionError(res?.error);
      if (error) {
        meta.errorCode = error.code;
        publish();
        return { data: null, error };
      }
      if (res?.data && res.data.redirect && typeof res.data.url === "string") {
        meta.redirectUrl = res.data.url;
      }
      if (res?.data && res.data.twoFactorRedirect) {
        meta.twoFactorPending = true;
        if (Array.isArray(res.data.twoFactorMethods)) {
          meta.twoFactorMethods = res.data.twoFactorMethods.map((m) => String(m));
        }
      }
      publish();
      return { data: res?.data ?? null, error: null };
    },
    async switchOrganization(organizationId) {
      meta.errorCode = null;
      const res = await client.organization.setActive({ organizationId });
      const error = extractActionError(res?.error);
      if (error) {
        meta.errorCode = error.code;
        publish();
        return { data: null, error };
      }
      publish();
      return { data: res?.data ?? null, error: null };
    },
    async updateMemberRole(input) {
      meta.errorCode = null;
      const res = await client.organization.updateMemberRole(input);
      const error = extractActionError(res?.error);
      if (error) {
        meta.errorCode = error.code;
        publish();
        return { data: null, error };
      }
      publish();
      return { data: res?.data ?? null, error: null };
    },
    async refetch() {
      const atoms = client.$store.atoms;
      const tasks = [];
      if (atoms.session && typeof atoms.session.get().refetch === "function") {
        tasks.push(atoms.session.get().refetch({ query: { disableCookieCache: true } }));
      }
      if (atoms.activeOrganization && typeof atoms.activeOrganization.get().refetch === "function") {
        tasks.push(atoms.activeOrganization.get().refetch());
      }
      if (atoms.activeMemberRole && typeof atoms.activeMemberRole.get().refetch === "function") {
        tasks.push(atoms.activeMemberRole.get().refetch());
      }
      await Promise.all(tasks);
      publish();
    },
    async signOut() {
      meta.errorCode = null;
      meta.twoFactorPending = false;
      meta.twoFactorMethods = [];
      const res = await client.signOut();
      const error = extractActionError(res?.error);
      if (error) {
        meta.errorCode = error.code;
        publish();
        return { data: null, error };
      }
      publish();
      return { data: res?.data ?? null, error: null };
    },
    async verifyTwoFactor(input) {
      meta.errorCode = null;
      const res = await client.twoFactor.verifyTotp(input);
      const error = extractActionError(res?.error);
      if (error) {
        meta.errorCode = error.code;
        publish();
        return { data: null, error };
      }
      meta.twoFactorPending = false;
      meta.twoFactorMethods = [];
      publish();
      return { data: res?.data ?? null, error: null };
    },
  };

  return { client, meta, updateFromFramework, publish, actions };
}
`;

export async function buildBindingBundle(options: {
  binding: BindingName;
  source: string;
  define?: Record<string, string>;
  banner?: string;
  plugins?: Plugin[];
}): Promise<string> {
  const buildOptions: BuildOptions = {
    stdin: {
      contents: options.source,
      resolveDir: COMPAT_ROOT,
      sourcefile: `${options.binding}-binding-entry.js`,
      loader: "js",
    },
    bundle: true,
    format: "iife",
    platform: "browser",
    conditions: ["browser"],
    mainFields: ["browser", "module", "main"],
    write: false,
    define: {
      "process.env.NODE_ENV": '"test"',
      ...(options.define ?? {}),
    },
    ...(options.banner ? { banner: { js: options.banner } } : {}),
    ...(options.plugins ? { plugins: options.plugins } : {}),
  };
  const result = await build(buildOptions);
  if (result.errors.length > 0) {
    throw new Error(
      `${options.binding} binding bundle failed: ${result.errors.map((e) => e.text).join("; ")}`,
    );
  }
  const output = result.outputFiles?.[0];
  if (!output) {
    throw new Error(`${options.binding} binding bundle produced no output`);
  }
  return output.text;
}

const routedPages = new WeakSet<Page>();

async function ensureBindingRoutes(
  page: Page,
  profile: BrowserBindingProfile,
): Promise<void> {
  if (routedPages.has(page)) return;
  routedPages.add(page);
  await page.route(`${profile.origin}${HARNESS_PATH}**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: '<!doctype html><html><body><div id="bloody-binding-root"></div></body></html>',
    }),
  );
  await page.route(`${profile.origin}${REDIRECT_PREFIX}**`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: '<!doctype html><html><body><div id="bloody-redirect-target">redirected</div></body></html>',
    }),
  );
}

function delay(ms: number): Promise<void> {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, ms));
}

export function createBrowserBindingHarness(
  name: BindingName,
  page: Page,
  profile: BrowserBindingProfile,
  loadBundle: () => Promise<string>,
): BindingHarness {
  return {
    name,
    page,
    async mount(options: BindingMountOptions = {}) {
      await ensureBindingRoutes(page, profile);
      const nonce = randomBytes(6).toString("hex");
      await page.goto(
        `${profile.origin}${HARNESS_PATH}?binding=${encodeURIComponent(name)}&nonce=${nonce}`,
      );
      await page.addScriptTag({ content: await loadBundle() });
      await page.evaluate(
        ({ origin, basePath, initialSession, twoFactorPage }) => {
          const mountFn = (
            globalThis as unknown as {
              __bloodyBindingMount?: (opts: {
                origin: string;
                basePath: string;
                initialSession?: unknown;
                twoFactorPage?: string;
              }) => void;
            }
          ).__bloodyBindingMount;
          if (typeof mountFn !== "function") {
            throw new Error("Binding bundle did not register __bloodyBindingMount");
          }
          mountFn({
            origin,
            basePath,
            ...(initialSession !== undefined ? { initialSession } : {}),
            ...(twoFactorPage !== undefined ? { twoFactorPage } : {}),
          });
        },
        {
          origin: profile.origin,
          basePath: profile.basePath,
          initialSession: options.initialSession,
          twoFactorPage: options.twoFactorPage,
        },
      );
    },
    async snapshot(): Promise<ClientState> {
      return await page.evaluate(() => {
        const state = (
          globalThis as unknown as { __bloodyBindingState?: ClientState }
        ).__bloodyBindingState;
        if (!state) {
          throw new Error("Binding state is unavailable (not mounted)");
        }
        return state;
      });
    },
    async waitFor(
      predicate: (state: ClientState) => boolean,
      options: { timeoutMs?: number; description?: string } = {},
    ): Promise<ClientState> {
      const timeoutMs = options.timeoutMs ?? 12_000;
      const deadline = Date.now() + timeoutMs;
      let latest = await this.snapshot();
      while (!predicate(latest)) {
        if (Date.now() >= deadline) {
          throw new Error(
            `Timed out waiting for ${options.description ?? name} state; last snapshot: ${JSON.stringify(latest)}`,
          );
        }
        await delay(30);
        latest = await this.snapshot();
      }
      return latest;
    },
    async signIn(credentials) {
      try {
        return await page.evaluate(async (creds) => {
          const actions = (
            globalThis as unknown as {
              __bloodyBindingActions: {
                signIn(input: object): Promise<ClientActionResult>;
              };
            }
          ).__bloodyBindingActions;
          return await actions.signIn(creds);
        }, credentials);
      } catch (error) {
        if (
          credentials.callbackURL &&
          error instanceof Error &&
          /Execution context was destroyed/i.test(error.message)
        ) {
          return { data: { redirect: true, url: credentials.callbackURL }, error: null };
        }
        throw error;
      }
    },
    async switchOrganization(organizationId) {
      return await page.evaluate(async (orgId) => {
        const actions = (
          globalThis as unknown as {
            __bloodyBindingActions: {
              switchOrganization(id: string): Promise<ClientActionResult>;
            };
          }
        ).__bloodyBindingActions;
        return await actions.switchOrganization(orgId);
      }, organizationId);
    },
    async updateMemberRole(input) {
      return await page.evaluate(async (payload) => {
        const actions = (
          globalThis as unknown as {
            __bloodyBindingActions: {
              updateMemberRole(args: object): Promise<ClientActionResult>;
            };
          }
        ).__bloodyBindingActions;
        return await actions.updateMemberRole(payload);
      }, input);
    },
    async refetch() {
      await page.evaluate(async () => {
        const actions = (
          globalThis as unknown as {
            __bloodyBindingActions: { refetch(): Promise<void> };
          }
        ).__bloodyBindingActions;
        await actions.refetch();
      });
    },
    async signOut() {
      return await page.evaluate(async () => {
        const actions = (
          globalThis as unknown as {
            __bloodyBindingActions: { signOut(): Promise<ClientActionResult> };
          }
        ).__bloodyBindingActions;
        return await actions.signOut();
      });
    },
    async verifyTwoFactor(input) {
      return await page.evaluate(async (payload) => {
        const actions = (
          globalThis as unknown as {
            __bloodyBindingActions: {
              verifyTwoFactor(args: object): Promise<ClientActionResult>;
            };
          }
        ).__bloodyBindingActions;
        return await actions.verifyTwoFactor(payload);
      }, input);
    },
    async unmount() {
      await page
        .evaluate(() => {
          const unmountFn = (
            globalThis as unknown as { __bloodyBindingUnmount?: () => void }
          ).__bloodyBindingUnmount;
          if (typeof unmountFn === "function") {
            unmountFn();
          }
        })
        .catch(() => {});
    },
  };
}

let vanillaBindingBundlePromise: Promise<string> | null = null;

export async function loadVanillaBindingBundle(): Promise<string> {
  if (!vanillaBindingBundlePromise) {
    vanillaBindingBundlePromise = (async () => {
      const clientEntry = await resolveCompatSdkEntry("better-auth/client");
      const pluginsEntry = await resolveCompatSdkEntry(
        "better-auth/client/plugins",
      );
      const source = `
import { createAuthClient } from ${JSON.stringify(clientEntry)};
import { organizationClient, twoFactorClient } from ${JSON.stringify(pluginsEntry)};
${BINDING_BRIDGE_RUNTIME}

globalThis.__bloodyBindingMount = (options) => {
  const { client, updateFromFramework, actions } = createBindingController(
    "vanilla",
    createAuthClient,
    organizationClient,
    twoFactorClient,
    options,
  );
  let sessionVal = client.useSession.get();
  let orgVal = client.useActiveOrganization.get();
  let roleVal = client.useActiveMemberRole.get();
  const sync = () => updateFromFramework(sessionVal, orgVal, roleVal);

  const unsubs = [
    client.useSession.subscribe((v) => { sessionVal = v; sync(); }),
    client.useActiveOrganization.subscribe((v) => { orgVal = v; sync(); }),
    client.useActiveMemberRole.subscribe((v) => { roleVal = v; sync(); }),
  ];

  globalThis.__bloodyBindingActions = actions;
  globalThis.__bloodyBindingUnmount = () => {
    for (const unsub of unsubs.splice(0)) unsub();
  };
};
`;
      return await buildBindingBundle({ binding: "vanilla", source });
    })();
  }
  return vanillaBindingBundlePromise;
}

export function createVanillaBinding(
  page: Page,
  profile: BrowserBindingProfile,
): BindingHarness {
  return createBrowserBindingHarness(
    "vanilla",
    page,
    profile,
    loadVanillaBindingBundle,
  );
}
