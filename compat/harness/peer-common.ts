import type { Profile } from "./profile.js";

export type PeerEffectEvent =
  | {
      kind: "hook";
      name: string;
      data?: unknown;
    }
  | {
      kind: "delivery";
      name: string;
      channel: string;
      target: string;
      url: string;
      data?: unknown;
    };

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref();
  });
}

export function assertLoopbackPostgresUrl(
  url: string,
  label = "Reference",
): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`${label} database URL is malformed`);
  }
  if (parsed.protocol !== "postgres:" && parsed.protocol !== "postgresql:") {
    throw new Error(`${label} database URL must use PostgreSQL`);
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new Error(`${label} database URL must be loopback-only`);
  }
  if (!parsed.port) {
    throw new Error(`${label} database URL must include a port`);
  }
  if (parsed.pathname.length <= 1) {
    throw new Error(`${label} database URL must name a database`);
  }
}

export function redactionSecrets(
  url: string,
  profile: Pick<Profile, "keys" | "delivery" | "stripe">,
): string[] {
  const secrets = new Set<string>();
  if (url) secrets.add(url);
  if (profile.keys.secret) secrets.add(profile.keys.secret);
  for (const entry of profile.keys.previous ?? []) {
    if (entry.secret) secrets.add(entry.secret);
  }
  if (profile.keys.legacySecret) secrets.add(profile.keys.legacySecret);
  try {
    const password = new URL(url).password;
    if (password) {
      secrets.add(password);
      const decoded = decodeURIComponent(password);
      if (decoded) secrets.add(decoded);
    }
  } catch {
    // URL validation runs before secrets are built on the normal paths.
  }
  const delivery = profile.delivery;
  if (delivery) {
    for (const provider of [delivery.email, delivery.sms]) {
      if (!provider) continue;
      for (const envName of [provider.urlEnv, provider.tokenEnv]) {
        const value = process.env[envName];
        if (typeof value === "string" && value.length > 0) {
          secrets.add(value);
        }
      }
    }
  }
  const stripe = profile.stripe;
  if (stripe) {
    for (const envName of [stripe.apiKeyEnv, stripe.webhookSecretEnv]) {
      const value = process.env[envName];
      if (typeof value === "string" && value.length > 0) {
        secrets.add(value);
      }
    }
  }
  return [...secrets]
    .filter((secret) => secret.length > 0)
    .sort((a, b) => b.length - a.length);
}

export function redactSecrets(text: string, secrets: readonly string[]): string {
  let redacted = text;
  for (const secret of secrets) {
    redacted = redacted.split(secret).join("[redacted]");
  }
  return redacted;
}

export function redactError(
  error: unknown,
  secrets: readonly string[],
): Error {
  if (error instanceof Error) {
    const sanitized = Object.create(Object.getPrototypeOf(error)) as Error;
    sanitized.name = redactSecrets(error.name, secrets);
    sanitized.message = redactSecrets(error.message, secrets);
    if (typeof error.stack === "string") {
      sanitized.stack = redactSecrets(error.stack, secrets);
    }
    return sanitized;
  }
  return new Error(redactSecrets(String(error), secrets));
}

export function normalizeDirectHeaders(headers: unknown): unknown {
  if (headers instanceof Headers) {
    return [...headers.entries()];
  }
  if (Array.isArray(headers)) {
    for (const entry of headers) {
      if (
        !Array.isArray(entry) ||
        entry.length !== 2 ||
        typeof entry[0] !== "string" ||
        typeof entry[1] !== "string"
      ) {
        throw new TypeError(
          "direct headers array entries must be [name, value] string pairs",
        );
      }
    }
    return headers;
  }
  if (isRecord(headers)) {
    const prototype = Object.getPrototypeOf(headers);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError(
        "direct headers must be a Headers instance, string pairs, or a plain string map",
      );
    }
    for (const value of Object.values(headers)) {
      if (typeof value !== "string") {
        throw new TypeError("direct headers map values must be strings");
      }
    }
    return headers;
  }
  throw new TypeError(
    "direct headers must be a Headers instance, string pairs, or a plain string map",
  );
}

export function normalizeDirectInput(
  input: object,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    ...(input as Record<string, unknown>),
  };
  if (
    Object.prototype.hasOwnProperty.call(payload, "headers") &&
    payload.headers !== undefined
  ) {
    payload.headers = normalizeDirectHeaders(payload.headers);
  }
  return payload;
}

export function parsePeerEffectEvent(
  value: unknown,
): PeerEffectEvent | null {
  if (!isRecord(value)) return null;
  if (value.kind === "hook" && typeof value.name === "string") {
    const event: PeerEffectEvent = { kind: "hook", name: value.name };
    if (value.data !== undefined) event.data = value.data;
    return event;
  }
  if (
    value.kind === "delivery" &&
    typeof value.name === "string" &&
    typeof value.channel === "string" &&
    typeof value.target === "string" &&
    typeof value.url === "string"
  ) {
    const event: PeerEffectEvent = {
      kind: "delivery",
      name: value.name,
      channel: value.channel,
      target: value.target,
      url: value.url,
    };
    if (value.data !== undefined) event.data = value.data;
    return event;
  }
  return null;
}
