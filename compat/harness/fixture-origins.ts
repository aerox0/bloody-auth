import { currentPairingId } from "./ownership.js";

// Module-level fixture servers (delivery sinks and OAuth peers) are shared by
// every pairing in a test file. Pairing-specific requests carry a path prefix
// so their mutable state can be selected by the active pairing context without
// colliding with provider-appended query strings or path segments.
const fixtureOrigins = new Set<string>();
const PAIRING_PREFIX = "/__bloody_pair/";

export function registerFixtureOrigin(origin: string): void {
  fixtureOrigins.add(origin);
}

export function unregisterFixtureOrigin(origin: string): void {
  fixtureOrigins.delete(origin);
}

export function prefixFixturePath(pathname: string, pairingId: string): string {
  if (!pairingId) return pathname;
  const path = pathname.startsWith("/") ? pathname : `/${pathname}`;
  return `${PAIRING_PREFIX}${encodeURIComponent(pairingId)}${path}`;
}

export function splitPairingPath(pathname: string): {
  pairingId: string;
  pathname: string;
} {
  if (!pathname.startsWith(PAIRING_PREFIX)) {
    return { pairingId: "", pathname };
  }
  const rest = pathname.slice(PAIRING_PREFIX.length);
  const slash = rest.indexOf("/");
  if (slash <= 0) return { pairingId: "", pathname };
  let pairingId: string;
  try {
    pairingId = decodeURIComponent(rest.slice(0, slash));
  } catch {
    return { pairingId: "", pathname };
  }
  return { pairingId, pathname: rest.slice(slash) || "/" };
}

export function markFixtureUrl(url: string, pairingId: string): string {
  if (!pairingId) return url;
  try {
    const parsed = new URL(url);
    parsed.pathname = prefixFixturePath(parsed.pathname, pairingId);
    return parsed.toString();
  } catch {
    return url;
  }
}

export function rewriteFixtureEnv(env: NodeJS.ProcessEnv): void {
  const pairingId = currentPairingId();
  if (!pairingId || fixtureOrigins.size === 0) return;
  for (const key of Object.keys(env)) {
    const value = env[key];
    if (typeof value !== "string" || !value.startsWith("https://")) continue;
    for (const origin of fixtureOrigins) {
      if (value !== origin && !value.startsWith(`${origin}/`)) continue;
      try {
        const url = new URL(value);
        // Browser authorization and logout URLs are parsed/asserted by tests
        // rather than fetched back to the peer; keep their paths stable. A
        // future back-channel fetch to one of these URLs would need its own
        // scoping mechanism instead of the default pairing slot.
        if (
          !url.pathname.endsWith("/authorize") &&
          !url.pathname.endsWith("/logout")
        ) {
          url.pathname = prefixFixturePath(url.pathname, pairingId);
          env[key] = url.toString();
        }
      } catch {
        // Leave malformed environment values untouched for validation.
      }
      break;
    }
  }
}
