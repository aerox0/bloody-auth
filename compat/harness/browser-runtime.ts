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
