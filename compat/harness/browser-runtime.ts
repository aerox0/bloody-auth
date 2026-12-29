import type { Browser } from "playwright";

// One Chromium process per Vitest worker, launched only by browser-using
// cases and reused across pairings with a fresh BrowserContext per pairing.
let sharedBrowser: Browser | null = null;
let browserStartup: Promise<Browser> | null = null;

process.once("exit", () => {
  const current = sharedBrowser;
  sharedBrowser = null;
  if (current) {
    try {
      void current.close().catch(() => {});
    } catch {
      // Process teardown must not throw.
    }
  }
});

export async function getSharedBrowser(): Promise<Browser> {
  if (sharedBrowser && sharedBrowser.isConnected()) {
    return sharedBrowser;
  }
  if (!browserStartup) {
    browserStartup = (async () => {
      const { chromium } = await import("playwright");
      const launched = await chromium.launch({
        headless: true,
        args: ["--no-sandbox"],
      });
      launched.on("disconnected", () => {
        if (sharedBrowser === launched) sharedBrowser = null;
      });
      sharedBrowser = launched;
      return launched;
    })().finally(() => {
      browserStartup = null;
    });
  }
  return await browserStartup;
}

export async function closeSharedBrowser(): Promise<void> {
  const pending = browserStartup;
  if (pending) {
    try {
      await pending;
    } catch {
      // Startup failure already rejected to the caller.
    }
  }
  const current = sharedBrowser;
  sharedBrowser = null;
  if (current) {
    await current.close();
  }
}

export type VirtualAuthenticatorOptions = {
  protocol?: "u2f" | "ctap2";
  transport?: "usb" | "nfc" | "ble" | "internal";
  hasResidentKey?: boolean;
  hasUserVerification?: boolean;
  isUserVerified?: boolean;
  automaticPresenceSimulation?: boolean;
  defaultBackupEligibility?: boolean;
  defaultBackupState?: boolean;
};

export type VirtualAuthenticatorHandle = {
  authenticatorId: string;
  setUserVerified(isUserVerified: boolean): Promise<void>;
  setAutomaticPresenceSimulation(enabled: boolean): Promise<void>;
  getCredentials(): Promise<
    Array<{
      credentialId: string;
      isResidentCredential: boolean;
      rpId?: string;
      signCount: number;
      userHandle?: string;
    }>
  >;
  clearCredentials(): Promise<void>;
  remove(): Promise<void>;
};

// Adds a Chromium CDP virtual authenticator to the page's browser context for
// real WebAuthn ceremonies. The authenticator stays attached until removed or
// the context closes.
export async function addVirtualAuthenticator(
  page: import("playwright").Page,
  options: VirtualAuthenticatorOptions = {},
): Promise<VirtualAuthenticatorHandle> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const response = (await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: options.protocol ?? "ctap2",
      transport: options.transport ?? "internal",
      hasResidentKey: options.hasResidentKey ?? true,
      hasUserVerification: options.hasUserVerification ?? true,
      isUserVerified: options.isUserVerified ?? true,
      automaticPresenceSimulation:
        options.automaticPresenceSimulation ?? true,
      ...(options.defaultBackupEligibility !== undefined
        ? { defaultBackupEligibility: options.defaultBackupEligibility }
        : {}),
      ...(options.defaultBackupState !== undefined
        ? { defaultBackupState: options.defaultBackupState }
        : {}),
    },
  })) as { authenticatorId: string };
  const authenticatorId = response.authenticatorId;
  return {
    authenticatorId,
    async setUserVerified(isUserVerified: boolean) {
      await cdp.send("WebAuthn.setUserVerified", {
        authenticatorId,
        isUserVerified,
      });
    },
    async setAutomaticPresenceSimulation(enabled: boolean) {
      await cdp.send("WebAuthn.setAutomaticPresenceSimulation", {
        authenticatorId,
        enabled,
      });
    },
    async getCredentials() {
      const result = (await cdp.send("WebAuthn.getCredentials", {
        authenticatorId,
      })) as {
        credentials: Array<{
          credentialId: string;
          isResidentCredential: boolean;
          rpId?: string;
          signCount: number;
          userHandle?: string;
        }>;
      };
      return result.credentials;
    },
    async clearCredentials() {
      await cdp.send("WebAuthn.clearCredentials", { authenticatorId });
    },
    async remove() {
      try {
        await cdp.send("WebAuthn.removeVirtualAuthenticator", {
          authenticatorId,
        });
      } catch {
        // Context teardown may already detach the session.
      }
      await cdp.detach().catch(() => {});
    },
  };
}
