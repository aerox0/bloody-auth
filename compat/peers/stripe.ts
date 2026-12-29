import { createHmac, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer, type Server } from "node:https";
import type { Socket } from "node:net";
import {
  generateDeliveryCertificates,
  type DeliveryCertificates,
} from "../harness/delivery-sink.js";
import {
  registerFixtureOrigin,
  splitPairingPath,
  unregisterFixtureOrigin,
} from "../harness/fixture-origins.js";
import { currentPairingId, registerPairingCleanupForId } from "../harness/ownership.js";

export type StripeMockCustomer = {
  id: string;
  object: "customer";
  email: string | null;
  name: string | null;
  metadata: Record<string, string>;
  deleted?: boolean;
  created: number;
};

export type StripeMockPrice = {
  id: string;
  object: "price";
  active: boolean;
  currency: string;
  lookup_key: string | null;
  recurring: {
    interval: "day" | "week" | "month" | "year";
    interval_count: number;
    usage_type: "licensed" | "metered";
  } | null;
  unit_amount: number;
};

export type StripeMockSubscriptionItem = {
  id: string;
  object: "subscription_item";
  price: StripeMockPrice;
  quantity?: number;
  current_period_start: number;
  current_period_end: number;
};

export type StripeMockSubscription = {
  id: string;
  object: "subscription";
  customer: string;
  status:
    | "active"
    | "canceled"
    | "incomplete"
    | "incomplete_expired"
    | "past_due"
    | "paused"
    | "trialing"
    | "unpaid";
  items: {
    object: "list";
    data: StripeMockSubscriptionItem[];
    has_more: boolean;
    url: string;
  };
  metadata: Record<string, string>;
  cancel_at_period_end: boolean;
  cancel_at: number | null;
  canceled_at: number | null;
  ended_at: number | null;
  trial_start: number | null;
  trial_end: number | null;
  schedule: string | null;
  cancellation_details: {
    comment: string | null;
    feedback: string | null;
    reason: string | null;
  } | null;
  created: number;
};

export type StripeMockCheckoutSession = {
  id: string;
  object: "checkout.session";
  mode: string;
  customer: string | null;
  customer_email: string | null;
  client_reference_id: string | null;
  subscription: string | null;
  payment_status: "paid" | "unpaid" | "no_payment_required";
  status: "open" | "complete" | "expired";
  success_url: string | null;
  cancel_url: string | null;
  locale: string | null;
  url: string;
  metadata: Record<string, string>;
  created: number;
};

export type StripeMockSchedulePhase = {
  start_date: number;
  end_date?: number;
  items: Array<{ price: string; quantity?: number }>;
  proration_behavior?: string;
};

export type StripeMockSchedule = {
  id: string;
  object: "subscription_schedule";
  customer: string;
  subscription: string | null;
  status: "not_started" | "active" | "completed" | "released" | "canceled";
  end_behavior: string;
  metadata: Record<string, string>;
  phases: StripeMockSchedulePhase[];
  created: number;
};

export type StripeMockBillingPortalSession = {
  id: string;
  object: "billing_portal.session";
  customer: string;
  return_url: string;
  locale: string | null;
  url: string;
  flow: Record<string, unknown> | null;
  created: number;
};

export type StripePeerRequest = {
  method: string;
  path: string;
  query: Record<string, string>;
  headers: Record<string, string>;
  rawBody: string;
  body: Record<string, unknown>;
  idempotencyKey: string | null;
};

export type StripePeerFault = {
  method?: string;
  pathPrefix?: string;
  pathExact?: string;
  status: number;
  code?: string;
  type?: string;
  message: string;
  once?: boolean;
};

export type StripePeerBehavior = {
  disableSearch?: boolean;
  checkoutPaymentStatus?: "paid" | "unpaid";
  cancelAlreadyScheduledError?: boolean;
};

export type StripePeer = {
  url: string;
  origin: string;
  caPath: string;
  caPem: string;
  readonly requests: StripePeerRequest[];
  readonly customers: StripeMockCustomer[];
  readonly subscriptions: StripeMockSubscription[];
  readonly checkoutSessions: StripeMockCheckoutSession[];
  readonly portalSessions: StripeMockBillingPortalSession[];
  readonly schedules: StripeMockSchedule[];
  configure(behavior: Partial<StripePeerBehavior>): void;
  setFault(fault: StripePeerFault): void;
  clearFaults(): void;
  upsertPrice(price: Partial<StripeMockPrice> & { id: string }): StripeMockPrice;
  upsertCustomer(
    customer: Partial<StripeMockCustomer> & { id?: string },
  ): StripeMockCustomer;
  upsertSubscription(
    subscription: Partial<StripeMockSubscription> & {
      id?: string;
      customer: string;
      priceId?: string;
    },
  ): StripeMockSubscription;
  getCheckoutSession(id: string): StripeMockCheckoutSession | undefined;
  getSubscription(id: string): StripeMockSubscription | undefined;
  clearRequests(): void;
  reset(): void;
  close(): Promise<void>;
};

export type SignStripeWebhookOptions = {
  timestamp?: number;
  extraV1?: string[];
  extraParts?: string[];
  scheme?: string;
};

/**
 * Independent Stripe webhook signature generator matching Stripe's exact v1
 * HMAC-SHA256 signed payload format: `${timestamp}.${rawPayload}`.
 */
export function signStripeWebhook(
  rawPayload: string | Buffer,
  secret: string,
  options: SignStripeWebhookOptions = {},
): string {
  const timestamp =
    options.timestamp !== undefined
      ? Math.floor(options.timestamp)
      : Math.floor(Date.now() / 1000);
  const scheme = options.scheme ?? "v1";
  const payloadBytes = Buffer.isBuffer(rawPayload)
    ? rawPayload
    : Buffer.from(rawPayload, "utf8");
  const prefix = Buffer.from(`${timestamp}.`, "utf8");
  const signedPayload = Buffer.concat([prefix, payloadBytes]);
  const digest = createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(signedPayload)
    .digest("hex");
  const parts: string[] = [`t=${timestamp}`];
  for (const extra of options.extraV1 ?? []) {
    parts.push(`${scheme}=${extra}`);
  }
  parts.push(`${scheme}=${digest}`);
  for (const extra of options.extraParts ?? []) {
    parts.push(extra);
  }
  return parts.join(",");
}

export function buildStripeEvent(
  type: string,
  dataObject: Record<string, unknown>,
  id?: string,
): Record<string, unknown> {
  return {
    id: id ?? `evt_${randomBytes(10).toString("hex")}`,
    object: "event",
    api_version: "2026-09-30.endive",
    created: Math.floor(Date.now() / 1000),
    data: {
      object: dataObject,
    },
    livemode: false,
    pending_webhooks: 1,
    request: {
      id: null,
      idempotency_key: null,
    },
    type,
  };
}

type IdempotencyEntry = {
  status: number;
  body: unknown;
};

type PairingStripeState = {
  seq: number;
  behavior: StripePeerBehavior;
  faults: StripePeerFault[];
  requests: StripePeerRequest[];
  customers: Map<string, StripeMockCustomer>;
  prices: Map<string, StripeMockPrice>;
  subscriptions: Map<string, StripeMockSubscription>;
  checkoutSessions: Map<string, StripeMockCheckoutSession>;
  portalSessions: Map<string, StripeMockBillingPortalSession>;
  schedules: Map<string, StripeMockSchedule>;
  idempotency: Map<string, IdempotencyEntry>;
};

function defaultPrices(): Map<string, StripeMockPrice> {
  const prices = new Map<string, StripeMockPrice>();
  const seeds: StripeMockPrice[] = [
    {
      id: "price_starter_monthly",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "starter_monthly",
      recurring: { interval: "month", interval_count: 1, usage_type: "licensed" },
      unit_amount: 1000,
    },
    {
      id: "price_starter_annual",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "starter_annual",
      recurring: { interval: "year", interval_count: 1, usage_type: "licensed" },
      unit_amount: 10000,
    },
    {
      id: "price_pro_monthly",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "pro_monthly",
      recurring: { interval: "month", interval_count: 1, usage_type: "licensed" },
      unit_amount: 2500,
    },
    {
      id: "price_pro_annual",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "pro_annual",
      recurring: { interval: "year", interval_count: 1, usage_type: "licensed" },
      unit_amount: 25000,
    },
    {
      id: "price_team_base",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "team_base",
      recurring: { interval: "month", interval_count: 1, usage_type: "licensed" },
      unit_amount: 5000,
    },
    {
      id: "price_team_seat",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "team_seat",
      recurring: { interval: "month", interval_count: 1, usage_type: "licensed" },
      unit_amount: 1000,
    },
    {
      id: "price_enterprise_base",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "enterprise_base",
      recurring: { interval: "month", interval_count: 1, usage_type: "licensed" },
      unit_amount: 15000,
    },
    {
      id: "price_enterprise_seat",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "enterprise_seat",
      recurring: { interval: "month", interval_count: 1, usage_type: "licensed" },
      unit_amount: 1500,
    },
    {
      id: "price_metered_monthly",
      object: "price",
      active: true,
      currency: "usd",
      lookup_key: "metered_monthly",
      recurring: { interval: "month", interval_count: 1, usage_type: "metered" },
      unit_amount: 500,
    },
  ];
  for (const seed of seeds) {
    prices.set(seed.id, seed);
  }
  return prices;
}

function createPairingState(): PairingStripeState {
  return {
    seq: 1,
    behavior: {},
    faults: [],
    requests: [],
    customers: new Map(),
    prices: defaultPrices(),
    subscriptions: new Map(),
    checkoutSessions: new Map(),
    portalSessions: new Map(),
    schedules: new Map(),
    idempotency: new Map(),
  };
}

function nextId(state: PairingStripeState, prefix: string): string {
  const id = `${prefix}_${state.seq}_${randomBytes(4).toString("hex")}`;
  state.seq += 1;
  return id;
}

function setNested(
  root: Record<string, unknown>,
  rawKey: string,
  value: string,
): void {
  const segments: string[] = [];
  const firstBracket = rawKey.indexOf("[");
  if (firstBracket === -1) {
    segments.push(rawKey);
  } else {
    segments.push(rawKey.slice(0, firstBracket));
    let rest = rawKey.slice(firstBracket);
    while (rest.startsWith("[")) {
      const close = rest.indexOf("]");
      if (close === -1) break;
      segments.push(rest.slice(1, close));
      rest = rest.slice(close + 1);
    }
  }
  let cursor: Record<string, unknown> | unknown[] = root;
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i] ?? "";
    const isLast = i === segments.length - 1;
    const nextSeg = segments[i + 1];
    const nextIsArrayIndex =
      nextSeg !== undefined && (nextSeg === "" || /^\d+$/.test(nextSeg));
    if (Array.isArray(cursor)) {
      const idx = seg === "" ? cursor.length : Number(seg);
      if (isLast) {
        cursor[idx] = value;
      } else {
        const existing = cursor[idx];
        if (typeof existing !== "object" || existing === null) {
          cursor[idx] = nextIsArrayIndex ? [] : {};
        }
        cursor = cursor[idx] as Record<string, unknown> | unknown[];
      }
    } else {
      if (isLast) {
        if (seg === "" && Array.isArray(cursor)) {
          cursor.push(value);
        } else {
          cursor[seg] = value;
        }
      } else {
        const existing = cursor[seg];
        if (typeof existing !== "object" || existing === null) {
          cursor[seg] = nextIsArrayIndex ? [] : {};
        }
        cursor = cursor[seg] as Record<string, unknown> | unknown[];
      }
    }
  }
}

function parseStripeFormBody(
  rawBody: string,
  contentType: string,
): Record<string, unknown> {
  const trimmed = rawBody.trim();
  if (!trimmed) return {};
  if (contentType.toLowerCase().includes("application/json")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return {};
    }
  }
  const out: Record<string, unknown> = {};
  const params = new URLSearchParams(trimmed);
  for (const [key, value] of params.entries()) {
    setNested(out, key, value);
  }
  return out;
}

function parseStripeQuery(searchParams: URLSearchParams): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of searchParams.entries()) {
    setNested(out, key, value);
  }
  return out;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function asBool(value: unknown): boolean | undefined {
  if (typeof value === "boolean") return value;
  if (value === "true") return true;
  if (value === "false") return false;
  return undefined;
}

function asStringRecord(value: unknown): Record<string, string> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return {};
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v !== undefined && v !== null) {
      out[k] = String(v);
    }
  }
  return out;
}

function asRecordList(value: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(value)) {
    return value.filter(
      (item): item is Record<string, unknown> =>
        typeof item === "object" && item !== null && !Array.isArray(item),
    );
  }
  if (typeof value === "object" && value !== null) {
    return Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([, item]) => item)
      .filter(
        (item): item is Record<string, unknown> =>
          typeof item === "object" && item !== null && !Array.isArray(item),
      );
  }
  return [];
}

function resolveOrSynthesizePrice(
  state: PairingStripeState,
  priceId: string,
): StripeMockPrice {
  const existing = state.prices.get(priceId);
  if (existing) return existing;
  const interval = priceId.toLowerCase().includes("annual") ||
    priceId.toLowerCase().includes("year")
    ? "year"
    : "month";
  const usageType = priceId.toLowerCase().includes("metered")
    ? "metered"
    : "licensed";
  const created: StripeMockPrice = {
    id: priceId,
    object: "price",
    active: true,
    currency: "usd",
    lookup_key: null,
    recurring: { interval, interval_count: 1, usage_type: usageType },
    unit_amount: 1000,
  };
  state.prices.set(priceId, created);
  return created;
}

function unescapeStripeSearch(value: string): string {
  return value.replaceAll('\\"', '"').replaceAll("\\\\", "\\");
}

function matchCustomerSearchQuery(
  customer: StripeMockCustomer,
  query: string,
): boolean {
  if (customer.deleted) return false;
  const clauses = query
    .split(/\s+AND\s+/i)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  for (const clause of clauses) {
    const negated = clause.startsWith("-");
    const expr = negated ? clause.slice(1).trim() : clause;
    let matched = false;
    const emailMatch = /^email:"((?:\\.|[^"\\])*)"$/.exec(expr);
    if (emailMatch) {
      const target = unescapeStripeSearch(emailMatch[1] ?? "");
      matched = (customer.email ?? "") === target;
    } else {
      const metaMatch =
        /^metadata\["((?:\\.|[^"\\])*)"\]:"((?:\\.|[^"\\])*)"$/.exec(expr);
      if (metaMatch) {
        const key = unescapeStripeSearch(metaMatch[1] ?? "");
        const target = unescapeStripeSearch(metaMatch[2] ?? "");
        matched = customer.metadata[key] === target;
      }
    }
    if (negated ? matched : !matched) {
      return false;
    }
  }
  return true;
}

function checkAuthorization(
  request: IncomingMessage,
  expectedApiKey?: string,
): boolean {
  const authHeader = request.headers.authorization;
  if (typeof authHeader !== "string" || authHeader.trim() === "") {
    return false;
  }
  let token = "";
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    token = authHeader.slice(7).trim();
  } else if (authHeader.toLowerCase().startsWith("basic ")) {
    try {
      const decoded = Buffer.from(authHeader.slice(6).trim(), "base64").toString(
        "utf8",
      );
      const colon = decoded.indexOf(":");
      token = colon >= 0 ? decoded.slice(0, colon) : decoded;
    } catch {
      return false;
    }
  } else {
    return false;
  }
  if (!token) return false;
  if (expectedApiKey !== undefined && token !== expectedApiKey) {
    return false;
  }
  return true;
}

export async function startStripePeer(options: {
  expectedApiKey?: string;
} = {}): Promise<StripePeer> {
  const certs: DeliveryCertificates = await generateDeliveryCertificates();
  const states = new Map<string, PairingStripeState>();

  const stateFor = (pairingId: string): PairingStripeState => {
    let current = states.get(pairingId);
    if (!current) {
      current = createPairingState();
      states.set(pairingId, current);
      if (pairingId) {
        registerPairingCleanupForId(pairingId, () => {
          states.delete(pairingId);
        });
      }
    }
    return current;
  };

  const activeState = (): PairingStripeState => stateFor(currentPairingId() ?? "");

  const sockets = new Set<Socket>();
  let origin = "";

  const server: Server = createServer(
    {
      cert: certs.serverCertPem,
      key: certs.serverKeyPem,
      requestTimeout: 0,
      headersTimeout: 0,
      keepAliveTimeout: 0,
    },
    (request: IncomingMessage, response: ServerResponse) => {
      void (async () => {
        const method = (request.method ?? "GET").toUpperCase();
        const parsedUrl = new URL(request.url ?? "/", origin || "https://127.0.0.1");
        const split = splitPairingPath(parsedUrl.pathname);
        const state = stateFor(split.pairingId);
        const pathname = split.pathname;

        const chunks: Buffer[] = [];
        for await (const chunk of request) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        const rawBody = Buffer.concat(chunks).toString("utf8");
        const contentType =
          typeof request.headers["content-type"] === "string"
            ? request.headers["content-type"]
            : "";
        const body = parseStripeFormBody(rawBody, contentType);
        const flatQuery: Record<string, string> = {};
        for (const [k, v] of parsedUrl.searchParams.entries()) {
          flatQuery[k] = v;
        }
        const nestedQuery = parseStripeQuery(parsedUrl.searchParams);
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(request.headers)) {
          if (typeof v === "string") headers[k.toLowerCase()] = v;
          else if (Array.isArray(v)) headers[k.toLowerCase()] = v.join(", ");
        }
        const idempotencyKey = headers["idempotency-key"] ?? null;

        state.requests.push({
          method,
          path: pathname,
          query: flatQuery,
          headers,
          rawBody,
          body,
          idempotencyKey,
        });

        const sendJson = (status: number, payload: unknown): void => {
          if (method === "POST" && idempotencyKey && status < 500) {
            state.idempotency.set(`${method}:${pathname}:${idempotencyKey}`, {
              status,
              body: payload,
            });
          }
          response.writeHead(status, { "content-type": "application/json" });
          response.end(JSON.stringify(payload));
        };

        const sendStripeError = (
          status: number,
          message: string,
          code = "invalid_request_error",
          type = "invalid_request_error",
        ): void => {
          response.writeHead(status, { "content-type": "application/json" });
          response.end(
            JSON.stringify({
              error: { type, code, message },
            }),
          );
        };

        if (!checkAuthorization(request, options.expectedApiKey)) {
          sendStripeError(
            401,
            "Invalid API Key provided",
            "api_key_expired",
            "authentication_error",
          );
          return;
        }

        if (method === "POST" && idempotencyKey) {
          const cached = state.idempotency.get(
            `${method}:${pathname}:${idempotencyKey}`,
          );
          if (cached) {
            response.writeHead(cached.status, {
              "content-type": "application/json",
              "idempotent-replayed": "true",
            });
            response.end(JSON.stringify(cached.body));
            return;
          }
        }

        // Fault injection check
        const faultIdx = state.faults.findIndex((fault) => {
          if (fault.method && fault.method.toUpperCase() !== method) {
            return false;
          }
          if (fault.pathExact && fault.pathExact !== pathname) {
            return false;
          }
          if (fault.pathPrefix && !pathname.startsWith(fault.pathPrefix)) {
            return false;
          }
          return true;
        });
        if (faultIdx >= 0) {
          const fault = state.faults[faultIdx]!;
          if (fault.once) {
            state.faults.splice(faultIdx, 1);
          }
          sendStripeError(
            fault.status,
            fault.message,
            fault.code ?? "api_error",
            fault.type ?? "api_error",
          );
          return;
        }

        const nowSec = Math.floor(Date.now() / 1000);

        // --- CUSTOMERS ---
        if (pathname === "/v1/customers" && method === "POST") {
          const customer: StripeMockCustomer = {
            id: nextId(state, "cus"),
            object: "customer",
            email: asString(body.email) ?? null,
            name: asString(body.name) ?? null,
            metadata: asStringRecord(body.metadata),
            created: nowSec,
          };
          state.customers.set(customer.id, customer);
          sendJson(200, customer);
          return;
        }

        if (pathname === "/v1/customers/search" && method === "GET") {
          if (state.behavior.disableSearch) {
            sendStripeError(
              400,
              "Search is not available in this region",
              "search_unavailable",
            );
            return;
          }
          const q = flatQuery.query ?? "";
          const limit = asNumber(flatQuery.limit) ?? 10;
          const matches = [...state.customers.values()]
            .filter((c) => matchCustomerSearchQuery(c, q))
            .slice(0, limit);
          sendJson(200, {
            object: "search_result",
            data: matches,
            has_more: false,
            url: "/v1/customers/search",
          });
          return;
        }

        if (pathname === "/v1/customers" && method === "GET") {
          const emailFilter = flatQuery.email;
          const limit = asNumber(flatQuery.limit) ?? 100;
          const startingAfter = flatQuery.starting_after;
          let list = [...state.customers.values()].filter((c) => !c.deleted);
          if (emailFilter !== undefined) {
            list = list.filter((c) => c.email === emailFilter);
          }
          if (startingAfter) {
            const idx = list.findIndex((c) => c.id === startingAfter);
            list = idx >= 0 ? list.slice(idx + 1) : [];
          }
          const page = list.slice(0, limit);
          sendJson(200, {
            object: "list",
            data: page,
            has_more: list.length > page.length,
            url: "/v1/customers",
          });
          return;
        }

        const customerMatch = /^\/v1\/customers\/([^/]+)$/.exec(pathname);
        if (customerMatch) {
          const id = decodeURIComponent(customerMatch[1]!);
          const customer = state.customers.get(id);
          if (!customer) {
            sendStripeError(404, `No such customer: '${id}'`, "resource_missing");
            return;
          }
          if (method === "GET") {
            sendJson(200, customer);
            return;
          }
          if (method === "POST") {
            if (body.email !== undefined) {
              customer.email = asString(body.email) ?? null;
            }
            if (body.name !== undefined) {
              customer.name = asString(body.name) ?? null;
            }
            if (body.metadata !== undefined) {
              customer.metadata = {
                ...customer.metadata,
                ...asStringRecord(body.metadata),
              };
            }
            sendJson(200, customer);
            return;
          }
        }

        // --- PRICES ---
        if (pathname === "/v1/prices" && method === "GET") {
          const lookupRaw = nestedQuery.lookup_keys;
          const lookupKeys: string[] = Array.isArray(lookupRaw)
            ? lookupRaw.map(String)
            : typeof lookupRaw === "object" && lookupRaw !== null
              ? Object.values(lookupRaw as Record<string, unknown>).map(String)
              : typeof lookupRaw === "string"
                ? [lookupRaw]
                : [];
          const activeFilter = asBool(flatQuery.active);
          let list = [...state.prices.values()];
          if (lookupKeys.length > 0) {
            list = list.filter(
              (p) => p.lookup_key !== null && lookupKeys.includes(p.lookup_key),
            );
          }
          if (activeFilter !== undefined) {
            list = list.filter((p) => p.active === activeFilter);
          }
          sendJson(200, {
            object: "list",
            data: list,
            has_more: false,
            url: "/v1/prices",
          });
          return;
        }

        const priceMatch = /^\/v1\/prices\/([^/]+)$/.exec(pathname);
        if (priceMatch && method === "GET") {
          const id = decodeURIComponent(priceMatch[1]!);
          const price = resolveOrSynthesizePrice(state, id);
          sendJson(200, price);
          return;
        }

        // --- CHECKOUT SESSIONS ---
        if (pathname === "/v1/checkout/sessions" && method === "POST") {
          const sessionId = nextId(state, "cs_test");
          const customer = asString(body.customer) ?? null;
          const customerEmail = asString(body.customer_email) ?? null;
          const mode = asString(body.mode) ?? "subscription";
          const lineItems = asRecordList(body.line_items);
          const subData =
            typeof body.subscription_data === "object" &&
            body.subscription_data !== null
              ? (body.subscription_data as Record<string, unknown>)
              : {};
          const trialDays = asNumber(subData.trial_period_days);
          const metadata = asStringRecord(body.metadata);
          const subMetadata = asStringRecord(subData.metadata);

          let createdSubId: string | null = null;
          if (mode === "subscription") {
            let subCustomer = customer;
            if (!subCustomer && customerEmail) {
              const autoCustomer: StripeMockCustomer = {
                id: nextId(state, "cus"),
                object: "customer",
                email: customerEmail,
                name: null,
                metadata: {},
                created: nowSec,
              };
              state.customers.set(autoCustomer.id, autoCustomer);
              subCustomer = autoCustomer.id;
            }
            const periodEnd = nowSec + 30 * 24 * 60 * 60;
            const subItems: StripeMockSubscriptionItem[] = lineItems.map(
              (li) => {
                const priceId = asString(li.price) ?? "price_pro_monthly";
                const price = resolveOrSynthesizePrice(state, priceId);
                const quantity = asNumber(li.quantity);
                return {
                  id: nextId(state, "si"),
                  object: "subscription_item",
                  price,
                  ...(price.recurring?.usage_type === "metered"
                    ? {}
                    : { quantity: quantity ?? 1 }),
                  current_period_start: nowSec,
                  current_period_end: periodEnd,
                };
              },
            );
            const hasTrial = trialDays !== undefined && trialDays > 0;
            const sub: StripeMockSubscription = {
              id: nextId(state, "sub"),
              object: "subscription",
              customer: subCustomer ?? "",
              status: hasTrial ? "trialing" : "active",
              items: {
                object: "list",
                data: subItems,
                has_more: false,
                url: "/v1/subscription_items",
              },
              metadata: { ...metadata, ...subMetadata },
              cancel_at_period_end: false,
              cancel_at: null,
              canceled_at: null,
              ended_at: null,
              trial_start: hasTrial ? nowSec : null,
              trial_end: hasTrial ? nowSec + trialDays * 24 * 60 * 60 : null,
              schedule: null,
              cancellation_details: null,
              created: nowSec,
            };
            state.subscriptions.set(sub.id, sub);
            createdSubId = sub.id;
          }

          const session: StripeMockCheckoutSession = {
            id: sessionId,
            object: "checkout.session",
            mode,
            customer,
            customer_email: customerEmail,
            client_reference_id: asString(body.client_reference_id) ?? null,
            subscription: createdSubId,
            payment_status: state.behavior.checkoutPaymentStatus ?? "paid",
            status: "complete",
            success_url: asString(body.success_url) ?? null,
            cancel_url: asString(body.cancel_url) ?? null,
            locale: asString(body.locale) ?? null,
            url: `${origin}/checkout/${sessionId}`,
            metadata,
            created: nowSec,
          };
          state.checkoutSessions.set(session.id, session);
          sendJson(200, session);
          return;
        }

        const checkoutMatch = /^\/v1\/checkout\/sessions\/([^/]+)$/.exec(pathname);
        if (checkoutMatch && method === "GET") {
          const id = decodeURIComponent(checkoutMatch[1]!);
          const session = state.checkoutSessions.get(id);
          if (!session) {
            sendStripeError(
              404,
              `No such checkout.session: '${id}'`,
              "resource_missing",
            );
            return;
          }
          sendJson(200, session);
          return;
        }

        // --- SUBSCRIPTIONS ---
        if (pathname === "/v1/subscriptions" && method === "GET") {
          const customerFilter = flatQuery.customer;
          const statusFilter = flatQuery.status;
          const limit = asNumber(flatQuery.limit) ?? 100;
          const startingAfter = flatQuery.starting_after;
          let list = [...state.subscriptions.values()];
          if (customerFilter) {
            list = list.filter((s) => s.customer === customerFilter);
          }
          if (statusFilter && statusFilter !== "all") {
            list = list.filter((s) => s.status === statusFilter);
          }
          if (startingAfter) {
            const idx = list.findIndex((s) => s.id === startingAfter);
            list = idx >= 0 ? list.slice(idx + 1) : [];
          }
          const page = list.slice(0, limit);
          sendJson(200, {
            object: "list",
            data: page,
            has_more: list.length > page.length,
            url: "/v1/subscriptions",
          });
          return;
        }

        if (pathname === "/v1/subscriptions" && method === "POST") {
          const customer = asString(body.customer) ?? "";
          const items = asRecordList(body.items);
          const periodEnd = nowSec + 30 * 24 * 60 * 60;
          const sub: StripeMockSubscription = {
            id: nextId(state, "sub"),
            object: "subscription",
            customer,
            status:
              (asString(body.status) as StripeMockSubscription["status"]) ??
              "active",
            items: {
              object: "list",
              data: items.map((item) => {
                const price = resolveOrSynthesizePrice(
                  state,
                  asString(item.price) ?? "price_pro_monthly",
                );
                return {
                  id: nextId(state, "si"),
                  object: "subscription_item",
                  price,
                  quantity: asNumber(item.quantity) ?? 1,
                  current_period_start: nowSec,
                  current_period_end: periodEnd,
                };
              }),
              has_more: false,
              url: "/v1/subscription_items",
            },
            metadata: asStringRecord(body.metadata),
            cancel_at_period_end: false,
            cancel_at: null,
            canceled_at: null,
            ended_at: null,
            trial_start: null,
            trial_end: null,
            schedule: null,
            cancellation_details: null,
            created: nowSec,
          };
          state.subscriptions.set(sub.id, sub);
          sendJson(200, sub);
          return;
        }

        const subMatch = /^\/v1\/subscriptions\/([^/]+)$/.exec(pathname);
        if (subMatch) {
          const id = decodeURIComponent(subMatch[1]!);
          const sub = state.subscriptions.get(id);
          if (!sub) {
            sendStripeError(
              404,
              `No such subscription: '${id}'`,
              "resource_missing",
            );
            return;
          }
          if (method === "GET") {
            sendJson(200, sub);
            return;
          }
          if (method === "POST") {
            if (body.cancel_at_period_end !== undefined) {
              const flag = asBool(body.cancel_at_period_end);
              if (flag !== undefined) {
                sub.cancel_at_period_end = flag;
                if (flag) {
                  sub.canceled_at = nowSec;
                } else {
                  sub.canceled_at = null;
                }
              }
            }
            if (body.cancel_at !== undefined) {
              if (body.cancel_at === "" || body.cancel_at === null) {
                sub.cancel_at = null;
                sub.canceled_at = null;
              } else {
                const ts = asNumber(body.cancel_at);
                if (ts !== undefined) {
                  sub.cancel_at = ts;
                  sub.canceled_at = nowSec;
                }
              }
            }
            if (body.metadata !== undefined) {
              sub.metadata = {
                ...sub.metadata,
                ...asStringRecord(body.metadata),
              };
            }
            if (body.items !== undefined) {
              const itemUpdates = asRecordList(body.items);
              for (const upd of itemUpdates) {
                const itemId = asString(upd.id);
                const deleted = asBool(upd.deleted) === true;
                if (itemId) {
                  const existingIdx = sub.items.data.findIndex(
                    (it) => it.id === itemId,
                  );
                  if (existingIdx >= 0) {
                    if (deleted) {
                      sub.items.data.splice(existingIdx, 1);
                    } else {
                      const target = sub.items.data[existingIdx]!;
                      const newPriceId = asString(upd.price);
                      if (newPriceId) {
                        target.price = resolveOrSynthesizePrice(state, newPriceId);
                      }
                      const newQty = asNumber(upd.quantity);
                      if (newQty !== undefined) {
                        target.quantity = newQty;
                      }
                    }
                  }
                } else if (!deleted) {
                  const priceId = asString(upd.price);
                  if (priceId) {
                    const price = resolveOrSynthesizePrice(state, priceId);
                    sub.items.data.push({
                      id: nextId(state, "si"),
                      object: "subscription_item",
                      price,
                      quantity: asNumber(upd.quantity) ?? 1,
                      current_period_start: nowSec,
                      current_period_end: nowSec + 30 * 24 * 60 * 60,
                    });
                  }
                }
              }
            }
            sendJson(200, sub);
            return;
          }
          if (method === "DELETE") {
            sub.status = "canceled";
            sub.canceled_at = nowSec;
            sub.ended_at = nowSec;
            sendJson(200, sub);
            return;
          }
        }

        // --- SUBSCRIPTION SCHEDULES ---
        if (pathname === "/v1/subscription_schedules" && method === "GET") {
          const customerFilter = flatQuery.customer;
          let list = [...state.schedules.values()];
          if (customerFilter) {
            list = list.filter((s) => s.customer === customerFilter);
          }
          sendJson(200, {
            object: "list",
            data: list,
            has_more: false,
            url: "/v1/subscription_schedules",
          });
          return;
        }

        if (pathname === "/v1/subscription_schedules" && method === "POST") {
          const fromSubId = asString(body.from_subscription);
          const sub = fromSubId ? state.subscriptions.get(fromSubId) : undefined;
          if (fromSubId && !sub) {
            sendStripeError(
              404,
              `No such subscription: '${fromSubId}'`,
              "resource_missing",
            );
            return;
          }
          const firstItem = sub?.items.data[0];
          const schedule: StripeMockSchedule = {
            id: nextId(state, "sub_sched"),
            object: "subscription_schedule",
            customer: sub?.customer ?? asString(body.customer) ?? "",
            subscription: sub?.id ?? null,
            status: "active",
            end_behavior: "release",
            metadata: asStringRecord(body.metadata),
            phases: sub
              ? [
                  {
                    start_date: firstItem?.current_period_start ?? nowSec,
                    end_date:
                      firstItem?.current_period_end ??
                      nowSec + 30 * 24 * 60 * 60,
                    items: sub.items.data.map((it) => ({
                      price: it.price.id,
                      ...(it.quantity !== undefined
                        ? { quantity: it.quantity }
                        : {}),
                    })),
                  },
                ]
              : [],
            created: nowSec,
          };
          state.schedules.set(schedule.id, schedule);
          if (sub) {
            sub.schedule = schedule.id;
          }
          sendJson(200, schedule);
          return;
        }

        const schedReleaseMatch =
          /^\/v1\/subscription_schedules\/([^/]+)\/release$/.exec(pathname);
        if (schedReleaseMatch && method === "POST") {
          const id = decodeURIComponent(schedReleaseMatch[1]!);
          const schedule = state.schedules.get(id);
          if (!schedule) {
            sendStripeError(
              404,
              `No such subscription_schedule: '${id}'`,
              "resource_missing",
            );
            return;
          }
          schedule.status = "released";
          if (schedule.subscription) {
            const sub = state.subscriptions.get(schedule.subscription);
            if (sub && sub.schedule === schedule.id) {
              sub.schedule = null;
            }
          }
          sendJson(200, schedule);
          return;
        }

        const schedMatch = /^\/v1\/subscription_schedules\/([^/]+)$/.exec(
          pathname,
        );
        if (schedMatch) {
          const id = decodeURIComponent(schedMatch[1]!);
          const schedule = state.schedules.get(id);
          if (!schedule) {
            sendStripeError(
              404,
              `No such subscription_schedule: '${id}'`,
              "resource_missing",
            );
            return;
          }
          if (method === "GET") {
            sendJson(200, schedule);
            return;
          }
          if (method === "POST") {
            if (body.end_behavior !== undefined) {
              schedule.end_behavior =
                asString(body.end_behavior) ?? schedule.end_behavior;
            }
            if (body.metadata !== undefined) {
              schedule.metadata = {
                ...schedule.metadata,
                ...asStringRecord(body.metadata),
              };
            }
            if (body.phases !== undefined) {
              schedule.phases = asRecordList(body.phases).map((phase) => {
                const endDate = asNumber(phase.end_date);
                const mappedPhase: StripeMockSchedulePhase = {
                  start_date: asNumber(phase.start_date) ?? nowSec,
                  items: asRecordList(phase.items).map((it) => {
                    const quantity = asNumber(it.quantity);
                    return quantity !== undefined
                      ? { price: asString(it.price) ?? "", quantity }
                      : { price: asString(it.price) ?? "" };
                  }),
                };
                if (endDate !== undefined) {
                  mappedPhase.end_date = endDate;
                }
                return mappedPhase;
              });
            }
            sendJson(200, schedule);
            return;
          }
        }

        // --- BILLING PORTAL SESSIONS ---
        if (pathname === "/v1/billing_portal/sessions" && method === "POST") {
          const customer = asString(body.customer) ?? "";
          if (!customer || !state.customers.has(customer)) {
            sendStripeError(
              404,
              `No such customer: '${customer}'`,
              "resource_missing",
            );
            return;
          }
          const flowData =
            typeof body.flow_data === "object" && body.flow_data !== null
              ? (body.flow_data as Record<string, unknown>)
              : null;
          if (
            state.behavior.cancelAlreadyScheduledError &&
            flowData?.type === "subscription_cancel"
          ) {
            sendStripeError(
              400,
              "This subscription is already set to be canceled",
              "invalid_request_error",
            );
            return;
          }
          const portalId = nextId(state, "bps");
          const portal: StripeMockBillingPortalSession = {
            id: portalId,
            object: "billing_portal.session",
            customer,
            return_url: asString(body.return_url) ?? "/",
            locale: asString(body.locale) ?? null,
            url: `${origin}/billing-portal/${portalId}`,
            flow: flowData,
            created: nowSec,
          };
          state.portalSessions.set(portal.id, portal);
          sendJson(200, portal);
          return;
        }

        sendStripeError(
          404,
          `Unrecognized request URL (${method}: ${pathname}).`,
          "invalid_request_error",
        );
      })().catch((err: unknown) => {
        if (!response.headersSent) {
          response.writeHead(500, { "content-type": "application/json" });
          response.end(
            JSON.stringify({
              error: {
                type: "api_error",
                code: "internal_error",
                message: err instanceof Error ? err.message : String(err),
              },
            }),
          );
        }
      });
    },
  );

  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => {
      sockets.delete(socket);
    });
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });

  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Stripe peer did not bind to an IPv4 port");
  }
  origin = `https://127.0.0.1:${address.port}`;
  registerFixtureOrigin(origin);

  return {
    url: origin,
    origin,
    caPath: certs.caPath,
    caPem: certs.caPem,
    get requests(): StripePeerRequest[] {
      return activeState().requests;
    },
    get customers(): StripeMockCustomer[] {
      return [...activeState().customers.values()];
    },
    get subscriptions(): StripeMockSubscription[] {
      return [...activeState().subscriptions.values()];
    },
    get checkoutSessions(): StripeMockCheckoutSession[] {
      return [...activeState().checkoutSessions.values()];
    },
    get portalSessions(): StripeMockBillingPortalSession[] {
      return [...activeState().portalSessions.values()];
    },
    get schedules(): StripeMockSchedule[] {
      return [...activeState().schedules.values()];
    },
    configure(behavior: Partial<StripePeerBehavior>): void {
      activeState().behavior = { ...activeState().behavior, ...behavior };
    },
    setFault(fault: StripePeerFault): void {
      activeState().faults.push(fault);
    },
    clearFaults(): void {
      activeState().faults.length = 0;
    },
    upsertPrice(
      price: Partial<StripeMockPrice> & { id: string },
    ): StripeMockPrice {
      const state = activeState();
      const existing = state.prices.get(price.id);
      const merged: StripeMockPrice = {
        id: price.id,
        object: "price",
        active: price.active ?? existing?.active ?? true,
        currency: price.currency ?? existing?.currency ?? "usd",
        lookup_key:
          price.lookup_key !== undefined
            ? price.lookup_key
            : (existing?.lookup_key ?? null),
        recurring:
          price.recurring !== undefined
            ? price.recurring
            : (existing?.recurring ?? {
                interval: "month",
                interval_count: 1,
                usage_type: "licensed",
              }),
        unit_amount: price.unit_amount ?? existing?.unit_amount ?? 1000,
      };
      state.prices.set(merged.id, merged);
      return merged;
    },
    upsertCustomer(
      customer: Partial<StripeMockCustomer> & { id?: string },
    ): StripeMockCustomer {
      const state = activeState();
      const id = customer.id ?? nextId(state, "cus");
      const nowSec = Math.floor(Date.now() / 1000);
      const merged: StripeMockCustomer = {
        id,
        object: "customer",
        email: customer.email ?? null,
        name: customer.name ?? null,
        metadata: customer.metadata ?? {},
        ...(customer.deleted !== undefined ? { deleted: customer.deleted } : {}),
        created: customer.created ?? nowSec,
      };
      state.customers.set(id, merged);
      return merged;
    },
    upsertSubscription(
      subscription: Partial<StripeMockSubscription> & {
        id?: string;
        customer: string;
        priceId?: string;
      },
    ): StripeMockSubscription {
      const state = activeState();
      const id = subscription.id ?? nextId(state, "sub");
      const nowSec = Math.floor(Date.now() / 1000);
      const periodEnd = nowSec + 30 * 24 * 60 * 60;
      const price = resolveOrSynthesizePrice(
        state,
        subscription.priceId ?? "price_pro_monthly",
      );
      const merged: StripeMockSubscription = {
        id,
        object: "subscription",
        customer: subscription.customer,
        status: subscription.status ?? "active",
        items: subscription.items ?? {
          object: "list",
          data: [
            {
              id: nextId(state, "si"),
              object: "subscription_item",
              price,
              quantity: 1,
              current_period_start: nowSec,
              current_period_end: periodEnd,
            },
          ],
          has_more: false,
          url: "/v1/subscription_items",
        },
        metadata: subscription.metadata ?? {},
        cancel_at_period_end: subscription.cancel_at_period_end ?? false,
        cancel_at: subscription.cancel_at ?? null,
        canceled_at: subscription.canceled_at ?? null,
        ended_at: subscription.ended_at ?? null,
        trial_start: subscription.trial_start ?? null,
        trial_end: subscription.trial_end ?? null,
        schedule: subscription.schedule ?? null,
        cancellation_details: subscription.cancellation_details ?? null,
        created: subscription.created ?? nowSec,
      };
      state.subscriptions.set(id, merged);
      return merged;
    },
    getCheckoutSession(id: string): StripeMockCheckoutSession | undefined {
      return activeState().checkoutSessions.get(id);
    },
    getSubscription(id: string): StripeMockSubscription | undefined {
      return activeState().subscriptions.get(id);
    },
    clearRequests(): void {
      activeState().requests.length = 0;
    },
    reset(): void {
      const id = currentPairingId() ?? "";
      states.set(id, createPairingState());
    },
    async close(): Promise<void> {
      unregisterFixtureOrigin(origin);
      for (const socket of sockets) {
        socket.destroy();
      }
      sockets.clear();
      await new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
      });
      await certs.close();
    },
  };
}
