import { readFile } from "node:fs/promises";
import { request as httpsRequest } from "node:https";
import type { Pool, PoolClient } from "pg";
import {
  type ProfileDeliveryProvider,
  type ProfileDeliveryTemplate,
  type ReferenceProfile,
} from "./profile.js";
import { isRecord } from "./peer-common.js";

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RESPONSE_BYTES = 4096;
const MAX_TEMPLATE_BYTES = 16384;
const MAX_VARIABLE_BYTES = 4096;
const MAX_RENDERED_BYTES = 65536;
const DELIVERY_NAME = /^[A-Za-z0-9_.-]+$/;
const DELIVERY_PLACEHOLDER = /^(?:url:)?[A-Za-z0-9_.-]+$/;
const DELIVERY_ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

const DELIVERY_MESSAGES: Record<string, string> = {
  delivery_unavailable: "delivery service is not configured",
  delivery_invalid_message: "invalid delivery message",
  delivery_invalid_template: "invalid delivery template",
  delivery_timeout: "delivery request timed out",
  delivery_tls_failed: "delivery TLS verification failed",
  delivery_redirect_refused: "delivery provider redirect refused",
  delivery_provider_error: "delivery provider rejected the request",
  delivery_failed: "delivery request failed",
  delivery_transaction_failed: "delivery transaction failed",
};

export class DeliveryFixtureError extends Error {
  readonly code: string;

  constructor(code: string, message?: string) {
    super(message ?? DELIVERY_MESSAGES[code] ?? "delivery request failed");
    this.name = code;
    this.code = code;
  }
}

export function deliveryFailure(code: string): DeliveryFixtureError {
  return new DeliveryFixtureError(code);
}

export type DeliveryMessageInput = {
  channel: "email" | "sms";
  recipient: string;
  template: string;
  variables: Record<string, string>;
};

export type DeliveryResult = {
  delivered: true;
  channel: "email" | "sms";
  template: string;
};

export type DeliveryEffectEvent = {
  kind: "delivery";
  name: string;
  channel: string;
  target: string;
  url: string;
  data: { template: string };
};

function hasControlCharacter(value: string, allowNewline = false): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code === 0x7f) return true;
    if (code < 0x20 && !(allowNewline && code === 0x0a)) return true;
  }
  return false;
}

export function validateDeliveryTemplateText(value: string): string {
  if (value.length === 0 || value.length > MAX_TEMPLATE_BYTES) {
    throw deliveryFailure("delivery_invalid_template");
  }
  if (hasControlCharacter(value, true)) {
    throw deliveryFailure("delivery_invalid_template");
  }
  let index = 0;
  while (index < value.length) {
    const open = value.indexOf("{{", index);
    const close = value.indexOf("}}", index);
    if (close >= 0 && (open < 0 || close < open)) {
      throw deliveryFailure("delivery_invalid_template");
    }
    if (open < 0) break;
    const end = value.indexOf("}}", open + 2);
    if (end < 0) throw deliveryFailure("delivery_invalid_template");
    const name = value.slice(open + 2, end);
    if (!DELIVERY_PLACEHOLDER.test(name)) {
      throw deliveryFailure("delivery_invalid_template");
    }
    index = end + 2;
  }
  return value;
}

export function htmlEscape(value: string): string {
  let out = "";
  for (let index = 0; index < value.length; index++) {
    const char = value[index]!;
    if (char === "&") out += "&amp;";
    else if (char === "<") out += "&lt;";
    else if (char === ">") out += "&gt;";
    else if (char === '"') out += "&quot;";
    else if (char === "'") out += "&#39;";
    else out += char;
  }
  return out;
}

export function percentEncode(value: string): string {
  const bytes = Buffer.from(value, "utf8");
  let out = "";
  for (const byte of bytes) {
    const unreserved =
      (byte >= 0x41 && byte <= 0x5a) ||
      (byte >= 0x61 && byte <= 0x7a) ||
      (byte >= 0x30 && byte <= 0x39) ||
      byte === 0x2d ||
      byte === 0x2e ||
      byte === 0x5f ||
      byte === 0x7e;
    if (unreserved) {
      out += String.fromCharCode(byte);
    } else {
      out += `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

export function renderDeliveryTemplate(
  template: string,
  recipient: string,
  variables: Record<string, string>,
): string {
  validateDeliveryTemplateText(template);
  let out = "";
  let index = 0;
  while (index < template.length) {
    const open = template.indexOf("{{", index);
    if (open < 0) {
      out += template.slice(index);
      break;
    }
    out += template.slice(index, open);
    const end = template.indexOf("}}", open + 2);
    if (end < 0) throw deliveryFailure("delivery_invalid_template");
    const rawName = template.slice(open + 2, end);
    if (!DELIVERY_PLACEHOLDER.test(rawName)) {
      throw deliveryFailure("delivery_invalid_template");
    }
    const encoded = rawName.startsWith("url:");
    const name = encoded ? rawName.slice(4) : rawName;
    if (name.length === 0) throw deliveryFailure("delivery_invalid_template");
    const value =
      name === "recipient" ? recipient : variables[name];
    if (value === undefined) {
      throw deliveryFailure("delivery_invalid_message");
    }
    out += encoded ? percentEncode(value) : htmlEscape(value);
    if (out.length > MAX_RENDERED_BYTES) {
      throw deliveryFailure("delivery_invalid_message");
    }
    index = end + 2;
  }
  if (out.length > MAX_RENDERED_BYTES) {
    throw deliveryFailure("delivery_invalid_message");
  }
  return out;
}

export function parseDeliveryMessage(input: unknown): DeliveryMessageInput {
  if (!isRecord(input)) throw deliveryFailure("delivery_invalid_message");
  const channel = input.channel;
  if (channel !== "email" && channel !== "sms") {
    throw deliveryFailure("delivery_invalid_message");
  }
  const recipient = input.recipient;
  if (
    typeof recipient !== "string" ||
    recipient.length === 0 ||
    recipient.length > 512 ||
    hasControlCharacter(recipient)
  ) {
    throw deliveryFailure("delivery_invalid_message");
  }
  const template = input.template;
  if (
    typeof template !== "string" ||
    template.length === 0 ||
    template.length > 128 ||
    !DELIVERY_NAME.test(template)
  ) {
    throw deliveryFailure("delivery_invalid_message");
  }
  const variables: Record<string, string> = {};
  const rawVariables = input.variables;
  if (rawVariables !== undefined && rawVariables !== null) {
    if (!isRecord(rawVariables)) {
      throw deliveryFailure("delivery_invalid_message");
    }
    const entries = Object.entries(rawVariables);
    if (entries.length > 64) throw deliveryFailure("delivery_invalid_message");
    for (const [name, value] of entries) {
      if (
        name.length === 0 ||
        name.length > 128 ||
        !DELIVERY_NAME.test(name)
      ) {
        throw deliveryFailure("delivery_invalid_message");
      }
      if (
        typeof value !== "string" ||
        value.length > MAX_VARIABLE_BYTES ||
        hasControlCharacter(value)
      ) {
        throw deliveryFailure("delivery_invalid_message");
      }
      variables[name] = value;
    }
  }
  return { channel, recipient, template, variables };
}

function providerFor(
  profile: ReferenceProfile,
  channel: "email" | "sms",
): ProfileDeliveryProvider {
  const provider = profile.delivery?.[channel];
  if (!provider) throw deliveryFailure("delivery_unavailable");
  return provider;
}

function templateFor(
  profile: ReferenceProfile,
  message: DeliveryMessageInput,
): ProfileDeliveryTemplate {
  const template = profile.delivery?.templates.find(
    (entry) => entry.name === message.template,
  );
  if (!template) throw deliveryFailure("delivery_invalid_template");
  if (template.channel !== message.channel) {
    throw deliveryFailure("delivery_invalid_template");
  }
  return template;
}

export type RenderedDelivery = {
  provider: ProfileDeliveryProvider;
  template: ProfileDeliveryTemplate;
  body: string;
  link: string;
  trustRootsEnv?: string;
};

export function renderProfileDelivery(
  profile: ReferenceProfile,
  message: DeliveryMessageInput,
): RenderedDelivery {
  const provider = providerFor(profile, message.channel);
  const template = templateFor(profile, message);
  const body = renderDeliveryTemplate(
    template.body,
    message.recipient,
    message.variables,
  );
  const link =
    template.link.length === 0
      ? ""
      : renderDeliveryTemplate(
          template.link,
          message.recipient,
          message.variables,
        );
  return {
    provider,
    template,
    body,
    link,
    ...(profile.delivery?.trustRootsEnv !== undefined
      ? { trustRootsEnv: profile.delivery.trustRootsEnv }
      : {}),
  };
}

function validateEnvValue(value: string | undefined, label: string): string {
  if (value === undefined || value.length === 0) {
    throw deliveryFailure("delivery_unavailable");
  }
  if (label === "url") {
    let valid = value.startsWith("https://") && value.length <= 2048;
    for (let index = 0; index < value.length && valid; index++) {
      const code = value.charCodeAt(index);
      if (code <= 0x20 || code === 0x7f) valid = false;
    }
    if (!valid) {
      throw deliveryFailure("delivery_unavailable");
    }
  } else if (value.length > 4096 || hasControlCharacter(value)) {
    throw deliveryFailure("delivery_unavailable");
  } else {
    for (let index = 0; index < value.length; index++) {
      const code = value.charCodeAt(index);
      if (code <= 0x20 || code >= 0x7f) {
        throw deliveryFailure("delivery_unavailable");
      }
    }
  }
  return value;
}

function mapNodeError(error: unknown): DeliveryFixtureError {
  const code =
    isRecord(error) && typeof error.code === "string" ? error.code : "";
  if (code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT") {
    return deliveryFailure("delivery_timeout");
  }
  if (
    code.startsWith("ERR_TLS") ||
    code.includes("CERT") ||
    code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
    code === "SELF_SIGNED_CERT_IN_CHAIN" ||
    code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
    code === "HOSTNAME_MISMATCH"
  ) {
    return deliveryFailure("delivery_tls_failed");
  }
  return deliveryFailure("delivery_failed");
}

async function readTrustRoots(
  trustRootsEnv: string | undefined,
  env: NodeJS.ProcessEnv,
): Promise<string | undefined> {
  if (trustRootsEnv === undefined) return undefined;
  if (!DELIVERY_ENV_NAME.test(trustRootsEnv)) {
    throw deliveryFailure("delivery_tls_failed");
  }
  const path = env[trustRootsEnv];
  if (!path) throw deliveryFailure("delivery_tls_failed");
  try {
    return await readFile(path, "utf8");
  } catch {
    throw deliveryFailure("delivery_tls_failed");
  }
}

async function postDelivery(
  rendered: RenderedDelivery,
  message: DeliveryMessageInput,
  env: NodeJS.ProcessEnv,
): Promise<void> {
  const url = validateEnvValue(env[rendered.provider.urlEnv], "url");
  const token = validateEnvValue(env[rendered.provider.tokenEnv], "token");
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw deliveryFailure("delivery_unavailable");
  }
  if (
    parsedUrl.protocol !== "https:" ||
    parsedUrl.username ||
    parsedUrl.password
  ) {
    throw deliveryFailure("delivery_unavailable");
  }
  const ca = await readTrustRoots(rendered.trustRootsEnv, env);
  const payload = JSON.stringify({
    channel: message.channel,
    recipient: message.recipient,
    template: message.template,
    body: rendered.body,
    link: rendered.link,
  });
  if (Buffer.byteLength(payload, "utf8") > MAX_RENDERED_BYTES * 2) {
    throw deliveryFailure("delivery_invalid_message");
  }
  const timeoutMs = rendered.provider.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxResponseBytes =
    rendered.provider.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  await new Promise<void>((resolve, reject) => {
    let settled = false;
    let timer: NodeJS.Timeout | null = null;
    const finish = (error?: DeliveryFixtureError): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (error) reject(error);
      else resolve();
    };
    let request: ReturnType<typeof httpsRequest>;
    try {
      request = httpsRequest(
        parsedUrl,
        {
          method: "POST",
          agent: false,
          rejectUnauthorized: true,
          ...(ca !== undefined ? { ca } : {}),
          headers: {
            "content-type": "application/json",
            "content-length": String(Buffer.byteLength(payload, "utf8")),
            authorization: `Bearer ${token}`,
          },
        },
        (response) => {
          let bytes = 0;
          response.on("data", (chunk: Buffer) => {
            bytes += chunk.length;
            if (bytes > maxResponseBytes) {
              request.destroy();
              finish(deliveryFailure("delivery_failed"));
            }
          });
          response.on("end", () => {
            const status = response.statusCode ?? 0;
            if (status >= 300 && status < 400) {
              finish(deliveryFailure("delivery_redirect_refused"));
            } else if (status < 200 || status >= 300) {
              finish(deliveryFailure("delivery_provider_error"));
            } else {
              finish();
            }
          });
          response.on("error", () => finish(deliveryFailure("delivery_failed")));
        },
      );
    } catch {
      finish(deliveryFailure("delivery_failed"));
      return;
    }
    request.on("error", (error) => {
      finish(mapNodeError(error));
    });
    timer = setTimeout(() => {
      request.destroy();
      finish(deliveryFailure("delivery_timeout"));
    }, timeoutMs);
    request.end(payload);
  });
}

export function deliveryEffectsFor(
  profile: ReferenceProfile,
  message: DeliveryMessageInput,
  link: string,
): DeliveryEffectEvent[] {
  const events: DeliveryEffectEvent[] = [];
  for (const fixture of profile.effects?.deliveries ?? []) {
    if (fixture.delivery !== "delivery") continue;
    if (fixture.channel !== message.channel) continue;
    if (fixture.template !== message.template) continue;
    events.push({
      kind: "delivery",
      name: fixture.name,
      channel: fixture.channel,
      target: message.recipient,
      url: link,
      data: { template: message.template },
    });
  }
  return events;
}

export async function deliverProfileMessage(
  profile: ReferenceProfile,
  input: unknown,
  env: NodeJS.ProcessEnv,
): Promise<RenderedDelivery> {
  const message = parseDeliveryMessage(input);
  const rendered = renderProfileDelivery(profile, message);
  await postDelivery(rendered, message, env);
  return rendered;
}

export async function runReferenceDelivery(
  profile: ReferenceProfile,
  input: unknown,
  env: NodeJS.ProcessEnv,
  emitEffect: (effect: DeliveryEffectEvent) => void,
): Promise<DeliveryResult> {
  try {
    const message = parseDeliveryMessage(input);
    const rendered = renderProfileDelivery(profile, message);
    await postDelivery(rendered, message, env);
    for (const effect of deliveryEffectsFor(profile, message, rendered.link)) {
      emitEffect(effect);
    }
    return {
      delivered: true,
      channel: message.channel,
      template: message.template,
    };
  } catch (error) {
    if (error instanceof DeliveryFixtureError) throw error;
    throw deliveryFailure("delivery_failed");
  }
}

const RETRYABLE_SQL_CODES = new Set(["40001", "40P01", "55P03", "53300"]);

export async function runReferenceDeliveryTransaction(
  profile: ReferenceProfile,
  input: unknown,
  pool: Pool,
  env: NodeJS.ProcessEnv,
  emitEffect: (effect: DeliveryEffectEvent) => void,
): Promise<DeliveryResult> {
  let client: PoolClient | null = null;
  let committed = false;
  try {
    const message = parseDeliveryMessage(input);
    const mode =
      isRecord(input) && typeof input.mode === "string"
        ? input.mode
        : "commit";
    if (
      mode !== "commit" &&
      mode !== "retry" &&
      mode !== "rollback" &&
      mode !== "veto"
    ) {
      throw deliveryFailure("delivery_invalid_message");
    }
    const marker = isRecord(input) ? input.marker : undefined;
    if (
      typeof marker !== "string" ||
      marker.length === 0 ||
      marker.length > 256 ||
      hasControlCharacter(marker)
    ) {
      throw deliveryFailure("delivery_invalid_message");
    }
    const attemptsRaw = isRecord(input) ? input.attempts : undefined;
    const attempts =
      attemptsRaw === undefined
        ? 3
        : typeof attemptsRaw === "number" &&
            Number.isInteger(attemptsRaw) &&
            attemptsRaw >= 1 &&
            attemptsRaw <= 10
          ? attemptsRaw
          : 0;
    if (attempts === 0) throw deliveryFailure("delivery_invalid_message");
    const veto = isRecord(input) && input.veto === true;
    const rendered = renderProfileDelivery(profile, message);
    client = await pool.connect();
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + 60_000).toISOString();
    let committedThisRun = false;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      let began = false;
      try {
        await client.query("BEGIN");
        began = true;
        await client.query(
          `INSERT INTO "verification" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt")
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [marker, marker, marker, expiresAt, createdAt, createdAt],
        );
        if (mode === "rollback" || (mode === "veto" && veto)) {
          await client.query("ROLLBACK");
          began = false;
          throw deliveryFailure("delivery_transaction_failed");
        }
        await client.query("COMMIT");
        began = false;
        committedThisRun = true;
        break;
      } catch (error) {
        if (began) {
          try {
            await client.query("ROLLBACK");
          } catch {
            // The connection may already be aborted; release it below.
          }
        }
        if (error instanceof DeliveryFixtureError) throw error;
        const code =
          isRecord(error) && typeof error.code === "string" ? error.code : "";
        if (
          RETRYABLE_SQL_CODES.has(code) &&
          attempt < attempts &&
          mode === "retry"
        ) {
          continue;
        }
        throw deliveryFailure("delivery_transaction_failed");
      }
    }
    if (!committedThisRun) {
      throw deliveryFailure("delivery_transaction_failed");
    }
    committed = true;
    await postDelivery(rendered, message, env);
    for (const effect of deliveryEffectsFor(profile, message, rendered.link)) {
      emitEffect(effect);
    }
    return {
      delivered: true,
      channel: message.channel,
      template: message.template,
    };
  } catch (error) {
    if (error instanceof DeliveryFixtureError) throw error;
    throw deliveryFailure("delivery_failed");
  } finally {
    if (client) {
      if (!committed) {
        try {
          await client.query("ROLLBACK");
        } catch {
          // Best-effort cleanup of an aborted transaction.
        }
      }
      client.release();
    }
  }
}
