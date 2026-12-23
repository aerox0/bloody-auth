import type { Page } from "playwright";

export type BrowserOperation = "signUp" | "getSession" | "signOut";

export type BrowserResult = {
  error: string | null;
  email: string | null;
  hasSession: boolean;
  success: boolean | null;
};

export type BrowserRunInput = {
  origin: string;
  basePath: string;
  user?: { name: string; email: string; password: string };
};

export async function runSdk(
  page: Page,
  operation: BrowserOperation,
  input: BrowserRunInput,
): Promise<BrowserResult> {
  return await page.evaluate(
    async ({ operation: op, origin, basePath, user }) => {
      const sdk = (
        globalThis as unknown as {
          BetterAuthCompat: {
            createAuthClient(options: {
              baseURL: string;
              basePath: string;
            }): {
              signUp: {
                email(input: object): Promise<{ data?: any; error?: any }>;
              };
              signOut(): Promise<{ data?: any; error?: any }>;
              getSession(): Promise<{ data?: any; error?: any }>;
            };
          };
        }
      ).BetterAuthCompat;
      const client = sdk.createAuthClient({ baseURL: origin, basePath });
      if (op === "signUp") {
        const result = await client.signUp.email(user ?? {});
        return {
          error: result.error
            ? String(result.error.message ?? "error")
            : null,
          email: result.data?.user?.email ?? null,
          hasSession: Boolean(result.data?.session),
          success: null,
        };
      }
      if (op === "signOut") {
        const result = await client.signOut();
        return {
          error: result.error
            ? String(result.error.message ?? "error")
            : null,
          email: null,
          hasSession: false,
          success: result.data?.success ?? null,
        };
      }
      const result = await client.getSession();
      return {
        error: result.error ? String(result.error.message ?? "error") : null,
        email: result.data?.user?.email ?? null,
        hasSession: Boolean(result.data?.session),
        success: null,
      };
    },
    {
      operation,
      origin: input.origin,
      basePath: input.basePath,
      user: input.user,
    },
  );
}
