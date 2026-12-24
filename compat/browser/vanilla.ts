import type { BrowserContext, Cookie, Page } from "playwright";
import { loadSdkBundle, type Pair, type Side } from "../harness/pair.js";
import type { Profile } from "../harness/profile.js";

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

type BrowserProfile = Pick<Profile, "origin" | "basePath">;

export type VanillaContext = {
  context: BrowserContext;
  page: Page;
  close(): Promise<void>;
};

const HARNESS_PATH = "/__bloody_harness__";

async function vanillaCall<T>(
  page: Page,
  profile: BrowserProfile,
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
  profile: BrowserProfile,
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
  profile: BrowserProfile,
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
  profile: BrowserProfile,
): Promise<VanillaResult<VanillaSessionData>> {
  return vanillaCall<VanillaSessionData>(page, profile, {
    kind: "getSession",
  });
}

/// Sign out through the unmodified bundled SDK.
export function vanillaSignOut(
  page: Page,
  profile: BrowserProfile,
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
  profile: BrowserProfile,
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
