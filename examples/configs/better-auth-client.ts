/**
 * Drop-in Better Auth TypeScript client talking directly to a Bloody Auth server.
 *
 * Bloody Auth is wire-compatible with Better Auth v1.7.31: cookies, JSON
 * payloads, HTTP status codes, error codes, and plugin endpoints match upstream.
 *
 * Install in your frontend/JS app:
 *   npm install better-auth@1.7.31
 */
import { createAuthClient } from "better-auth/client";
import {
  apiKeyClient,
  organizationClient,
  twoFactorClient,
} from "better-auth/client/plugins";

export const authClient = createAuthClient({
  baseURL: "http://127.0.0.1:3000",
  plugins: [twoFactorClient(), organizationClient(), apiKeyClient()],
});

export async function demo(): Promise<void> {
  // 1. Sign up with email & password
  const signedUp = await authClient.signUp.email({
    name: "Ada Lovelace",
    email: "ada@example.com",
    password: "StrongPass123!",
  });
  console.log("Signed up:", signedUp.data?.user.email);

  // 2. Fetch current session (automatically sends better-auth.session_token cookie)
  const session = await authClient.getSession();
  console.log("Active session:", session.data?.session.id);

  // 3. Create an organization (when organization plugin is enabled)
  const org = await authClient.organization.create({
    name: "Acme Corp",
    slug: "acme-corp",
  });
  console.log("Created org:", org.data?.slug);

  // 4. Sign out
  await authClient.signOut();
}
