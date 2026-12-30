import type { Page } from "playwright";
import type { Pool } from "pg";
import type { Pair } from "./pair.js";
import type { PeerEffectEvent } from "./peer.js";
import { CORE_TABLES, type Profile } from "./profile.js";
import type { SideClient, SideId } from "./proxy.js";

export type ObservationType =
  | "empty"
  | "null"
  | "object"
  | "array"
  | "string"
  | "number"
  | "boolean"
  | "text"
  | "undefined";

export type Observation = {
  type: ObservationType;
  fields: string[];
  value: unknown;
};

export type CookieRecord = {
  name: string;
  value: string;
  path?: string;
  domain?: string;
  expires?: string;
  maxAge?: number;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: string;
};

export type RowChange = {
  table: string;
  row: Record<string, unknown>;
};

export type RowUpdate = {
  table: string;
  before: Record<string, unknown>;
  after: Record<string, unknown>;
};

export type DatabaseChange = {
  added: RowChange[];
  removed: RowChange[];
  changed: RowUpdate[];
};

export type DatabaseTableSnapshot = {
  table: string;
  columns: string[];
  rows: Array<Record<string, unknown>>;
};

export type DatabaseSnapshot = {
  tables: DatabaseTableSnapshot[];
};

export type ActionTrace = {
  index: number;
  actor: "a" | "b" | "browser";
  kind: "http" | "direct" | "sdk";
  operation: string;
  request?: { method: string; path: string };
  status?: number;
  body?: Observation;
  cookies?: Record<string, CookieRecord>;
  sdk?: Observation;
  database?: DatabaseChange;
  error?: string | null;
};

export type HookEffect = {
  name: string;
  peer: SideId;
  data?: unknown;
  sequence: number;
  actionIndex: number;
};

export type DeliveryEffect = {
  name: string;
  channel: string;
  target: string;
  url: string;
  peer: SideId;
  data?: unknown;
  sequence: number;
  actionIndex: number;
};

export type DateRule = {
  pattern: string;
  toleranceMs: number;
};

export type UrlRule = {
  pattern: string;
  randomQueryParams: readonly string[];
};

export type Normalization = {
  random: readonly string[];
  dates: readonly DateRule[];
  urls: readonly UrlRule[];
};

export type Trace = {
  actions: ActionTrace[];
  final: {
    cookies: Record<string, CookieRecord>;
    database: DatabaseSnapshot;
  };
  effects: {
    hooks: HookEffect[];
    deliveries: DeliveryEffect[];
  };
  normalization: Normalization;
  environment: {
    databaseUrl: string;
  };
};

export type Difference = {
  action: number | null;
  path: string;
  kind: string;
  detail: string;
};

const DATE_TOLERANCE_MS = 300_000;

const SESSION_COOKIE_NAMES = [
  "better-auth.session_token",
  "__Secure-better-auth.session_token",
  "better-auth.session_data",
  "__Secure-better-auth.session_data",
] as const;

const RANDOM_ROW_FIELDS = [
  "id",
  "userId",
  "accountId",
  "token",
  "password",
  "value",
  "accessToken",
  "refreshToken",
  "idToken",
] as const;

const DATE_COLUMNS = [
  "createdAt",
  "updatedAt",
  "expiresAt",
  "accessTokenExpiresAt",
  "refreshTokenExpiresAt",
] as const;

function randomFieldPatterns(): string[] {
  const patterns: string[] = [
    "actions/*/body/value/token",
    "actions/*/body/value/user/id",
    "actions/*/body/value/session/id",
    "actions/*/body/value/session/userId",
    "actions/*/body/value/session/token",
    "actions/*/sdk/value/data/token",
    "actions/*/sdk/value/data/user/id",
    "actions/*/sdk/value/data/session/id",
    "actions/*/sdk/value/data/session/userId",
    "actions/*/sdk/value/data/session/token",
    "effects/hooks/*/data/id",
    "effects/hooks/*/data/userId",
    "effects/hooks/*/data/token",
    "effects/hooks/*/data/user/id",
    "effects/hooks/*/data/session/id",
    "effects/hooks/*/data/session/userId",
    "effects/hooks/*/data/session/token",
    "effects/deliveries/*/data/token",
    "effects/deliveries/*/data/user/id",
  ];
  for (const name of SESSION_COOKIE_NAMES) {
    patterns.push(`actions/*/cookies/${name}/value`);
    patterns.push(`final/cookies/${name}/value`);
  }
  for (const field of RANDOM_ROW_FIELDS) {
    patterns.push(`actions/*/database/added/*/row/${field}`);
    patterns.push(`actions/*/database/removed/*/row/${field}`);
    patterns.push(`actions/*/database/changed/*/before/${field}`);
    patterns.push(`actions/*/database/changed/*/after/${field}`);
    patterns.push(`final/database/tables/*/rows/*/${field}`);
  }
  return patterns;
}

function dateRules(): DateRule[] {
  const rules: DateRule[] = [];
  const add = (pattern: string) => {
    rules.push({ pattern, toleranceMs: DATE_TOLERANCE_MS });
  };
  for (const column of ["createdAt", "updatedAt"] as const) {
    add(`actions/*/body/value/user/${column}`);
    add(`actions/*/sdk/value/data/user/${column}`);
    add(`effects/hooks/*/data/user/${column}`);
    add(`effects/deliveries/*/data/user/${column}`);
  }
  for (const column of ["expiresAt", "createdAt", "updatedAt"] as const) {
    add(`actions/*/body/value/session/${column}`);
    add(`actions/*/sdk/value/data/session/${column}`);
  }
  add("actions/*/cookies/*/expires");
  add("final/cookies/*/expires");
  for (const column of DATE_COLUMNS) {
    add(`actions/*/database/added/*/row/${column}`);
    add(`actions/*/database/removed/*/row/${column}`);
    add(`actions/*/database/changed/*/before/${column}`);
    add(`actions/*/database/changed/*/after/${column}`);
    add(`final/database/tables/*/rows/*/${column}`);
  }
  return rules;
}

const RANDOM_PATTERNS = randomFieldPatterns();
const DATE_RULES = dateRules();
const URL_RULES: readonly UrlRule[] = [
  {
    pattern: "effects/deliveries/*/url",
    randomQueryParams: ["token"],
  },
];

function createNormalization(): Normalization {
  return {
    random: [...RANDOM_PATTERNS],
    dates: DATE_RULES.map((rule) => ({ ...rule })),
    urls: URL_RULES.map((rule) => ({
      pattern: rule.pattern,
      randomQueryParams: [...rule.randomQueryParams],
    })),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

function sensitiveValues(
  profile: Pick<Profile, "keys" | "delivery">,
  databaseUrl: string,
): string[] {
  const values = new Set<string>();
  if (profile.keys.secret) values.add(profile.keys.secret);
  for (const entry of profile.keys.previous ?? []) {
    if (entry.secret) values.add(entry.secret);
  }
  if (profile.keys.legacySecret) values.add(profile.keys.legacySecret);
  if (databaseUrl) values.add(databaseUrl);
  try {
    const password = new URL(databaseUrl).password;
    if (password) {
      values.add(password);
      const decoded = decodeURIComponent(password);
      if (decoded) values.add(decoded);
    }
  } catch {
    // Database URL validation happens before recorder creation.
  }
  const delivery = profile.delivery;
  if (delivery) {
    for (const provider of [delivery.email, delivery.sms]) {
      if (!provider) continue;
      for (const envName of [provider.urlEnv, provider.tokenEnv]) {
        const value = process.env[envName];
        if (typeof value === "string" && value.length > 0) {
          values.add(value);
        }
      }
    }
  }
  return [...values]
    .filter((value) => value.length > 0)
    .sort((left, right) => right.length - left.length);
}

function redactSensitive(text: string, secrets: readonly string[]): string {
  let redacted = text;
  for (const secret of secrets) {
    redacted = redacted.split(secret).join("[redacted]");
  }
  return redacted;
}

function observationType(value: unknown): ObservationType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "undefined") return "undefined";
  if (typeof value === "object") return "object";
  if (typeof value === "string") return "string";
  if (typeof value === "number") return "number";
  if (typeof value === "boolean") return "boolean";
  return "text";
}

function collectFieldPaths(value: unknown): string[] {
  const paths = new Set<string>();
  const visit = (node: unknown, path: string): void => {
    if (Array.isArray(node)) {
      const arrayPath = path ? `${path}[]` : "[]";
      paths.add(arrayPath);
      for (const entry of node) visit(entry, arrayPath);
      return;
    }
    if (node !== null && typeof node === "object") {
      const record = node as Record<string, unknown>;
      for (const key of Object.keys(record).sort()) {
        const childPath = path ? `${path}.${key}` : key;
        paths.add(childPath);
        visit(record[key], childPath);
      }
    }
  };
  if (value !== null && typeof value === "object") visit(value, "");
  return [...paths].sort();
}

function observeValue(value: unknown): Observation {
  return {
    type: observationType(value),
    fields: collectFieldPaths(value),
    value,
  };
}

function observeBodyText(text: string): Observation {
  if (text.length === 0) {
    return { type: "empty", fields: [], value: null };
  }
  try {
    return observeValue(JSON.parse(text) as unknown);
  } catch {
    return { type: "text", fields: [], value: text };
  }
}

function parseSetCookie(header: string): CookieRecord | null {
  const parts = header.split(";").map((part) => part.trim());
  const first = parts.shift();
  if (!first) return null;
  const separator = first.indexOf("=");
  if (separator <= 0) return null;
  const name = first.slice(0, separator).trim();
  const value = first.slice(separator + 1).trim();
  if (!name) return null;
  const record: CookieRecord = { name, value };
  for (const attribute of parts) {
    if (!attribute) continue;
    const index = attribute.indexOf("=");
    const key = (index < 0 ? attribute : attribute.slice(0, index))
      .trim()
      .toLowerCase();
    const rawValue = index < 0 ? "" : attribute.slice(index + 1).trim();
    if (key === "path") record.path = rawValue;
    else if (key === "domain") record.domain = rawValue;
    else if (key === "expires") record.expires = rawValue;
    else if (key === "max-age") {
      const parsed = Number(rawValue);
      if (Number.isFinite(parsed)) record.maxAge = parsed;
    } else if (key === "httponly") record.httpOnly = true;
    else if (key === "secure") record.secure = true;
    else if (key === "samesite") record.sameSite = rawValue;
  }
  return record;
}

function cookieMap(records: readonly CookieRecord[]): Record<string, CookieRecord> {
  const map: Record<string, CookieRecord> = {};
  for (const record of [...records].sort((left, right) =>
    left.name.localeCompare(right.name),
  )) {
    map[record.name] = record;
  }
  return map;
}

function cookiesFromSetCookie(headers: readonly string[]): Record<string, CookieRecord> {
  const records: CookieRecord[] = [];
  for (const header of headers) {
    const parsed = parseSetCookie(header);
    if (parsed) records.push(parsed);
  }
  return cookieMap(records);
}

async function browserCookies(
  page: Page,
  origin: string,
): Promise<Record<string, CookieRecord>> {
  const cookies = await page.context().cookies(origin);
  const records: CookieRecord[] = cookies.map((cookie) => {
    const record: CookieRecord = { name: cookie.name, value: cookie.value };
    if (cookie.path !== undefined) record.path = cookie.path;
    if (cookie.domain !== undefined) record.domain = cookie.domain;
    if (cookie.expires !== undefined && cookie.expires > 0) {
      record.expires = new Date(cookie.expires * 1000).toISOString();
    }
    if (cookie.httpOnly !== undefined) record.httpOnly = cookie.httpOnly;
    if (cookie.secure !== undefined) record.secure = cookie.secure;
    if (cookie.sameSite !== undefined) record.sameSite = cookie.sameSite;
    return record;
  });
  return cookieMap(records);
}

function quoteIdentifier(identifier: string): string {
  return `"${identifier.replace(/"/g, '""')}"`;
}

function toPlain(value: unknown): unknown {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "bigint") return value.toString();
  if (Buffer.isBuffer(value)) return value.toString("base64");
  if (Array.isArray(value)) return value.map(toPlain);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      out[key] = toPlain(entry);
    }
    return out;
  }
  return value;
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "undefined";
}

function coreTableNames(profile: Profile): Array<{ model: string; table: string }> {
  const options = profile.options as Record<string, unknown>;
  return CORE_TABLES.map((model) => {
    const raw = options[model];
    if (
      typeof raw === "object" &&
      raw !== null &&
      !Array.isArray(raw) &&
      typeof (raw as Record<string, unknown>).modelName === "string" &&
      ((raw as Record<string, unknown>).modelName as string).length > 0
    ) {
      return { model, table: (raw as Record<string, unknown>).modelName as string };
    }
    return { model, table: model };
  });
}

async function snapshotDatabase(
  db: Pool,
  profile: Profile,
): Promise<DatabaseSnapshot> {
  const tables: DatabaseTableSnapshot[] = [];
  for (const { table } of coreTableNames(profile)) {
    const result = await db.query(
      `SELECT * FROM ${quoteIdentifier(profile.schema)}.${quoteIdentifier(table)}`,
    );
    const columns = result.fields.map((field) => field.name);
    const rows = result.rows
      .map((row) => toPlain(row) as Record<string, unknown>)
      .sort((left, right) => canonical(left).localeCompare(canonical(right)));
    tables.push({ table, columns, rows });
  }
  return { tables };
}

function rowKey(row: Record<string, unknown>): string {
  if (typeof row.id === "string" || typeof row.id === "number") {
    return `id:${String(row.id)}`;
  }
  return canonical(row);
}

function diffSnapshots(
  before: DatabaseSnapshot,
  after: DatabaseSnapshot,
): DatabaseChange {
  const added: RowChange[] = [];
  const removed: RowChange[] = [];
  const changed: RowUpdate[] = [];
  const beforeTables = new Map(
    before.tables.map((table) => [table.table, table]),
  );
  for (const afterTable of after.tables) {
    const beforeTable = beforeTables.get(afterTable.table);
    const beforeRows = new Map(
      (beforeTable?.rows ?? []).map((row) => [rowKey(row), row]),
    );
    const afterRows = new Map(afterTable.rows.map((row) => [rowKey(row), row]));
    const keys = [...new Set([...beforeRows.keys(), ...afterRows.keys()])].sort();
    for (const key of keys) {
      const beforeRow = beforeRows.get(key);
      const afterRow = afterRows.get(key);
      if (beforeRow && afterRow) {
        if (canonical(beforeRow) !== canonical(afterRow)) {
          changed.push({
            table: afterTable.table,
            before: beforeRow,
            after: afterRow,
          });
        }
      } else if (afterRow) {
        added.push({ table: afterTable.table, row: afterRow });
      } else if (beforeRow) {
        removed.push({ table: afterTable.table, row: beforeRow });
      }
    }
  }
  return { added, removed, changed };
}

type StartedAction = {
  action: ActionTrace;
  before: DatabaseSnapshot;
};

type SdkStartInput = { operation: string };

type SdkEndInput = {
  id: number;
  ok: boolean;
  value?: unknown;
  error?: { name?: string; message?: string };
};

export type PairRecorder = {
  wrapHttpClient(side: SideId, client: SideClient): SideClient;
  wrapDirect(
    side: SideId,
    direct: (operation: string, input: object) => Promise<unknown>,
  ): (operation: string, input: object) => Promise<unknown>;
  installSdkCapture(): Promise<void>;
  observeEffect(peer: SideId, event: PeerEffectEvent): void;
  snapshot(): Promise<Trace>;
};

type RecorderOptions = {
  profile: Profile;
  databaseUrl: string;
  db: Pool;
  page?: Page;
  origin: string;
};

class Recorder implements PairRecorder {
  private readonly actions: ActionTrace[] = [];
  private readonly hooks: HookEffect[] = [];
  private readonly deliveries: DeliveryEffect[] = [];
  private readonly pendingSdk = new Map<number, StartedAction>();
  private nextSdkId = 1;
  private effectSequence = 0;
  private activeActionIndex: number | null = null;
  private readonly secrets: readonly string[];

  constructor(private readonly options: RecorderOptions) {
    this.secrets = sensitiveValues(options.profile, options.databaseUrl);
  }

  private redact(text: string): string {
    return redactSensitive(text, this.secrets);
  }

  private async beginAction(
    actor: ActionTrace["actor"],
    kind: ActionTrace["kind"],
    operation: string,
    request?: { method: string; path: string },
  ): Promise<StartedAction> {
    const before = await snapshotDatabase(this.options.db, this.options.profile);
    const action: ActionTrace = {
      index: this.actions.length,
      actor,
      kind,
      operation,
    };
    if (request) action.request = request;
    this.actions.push(action);
    this.activeActionIndex = action.index;
    return { action, before };
  }

  private finishActive(action: ActionTrace): void {
    if (this.activeActionIndex === action.index) {
      this.activeActionIndex = null;
    }
  }

  private async finishHttp(
    started: StartedAction,
    response: Response,
  ): Promise<void> {
    const bodyText = await response.clone().text();
    const after = await snapshotDatabase(this.options.db, this.options.profile);
    started.action.status = response.status;
    started.action.body = observeBodyText(bodyText);
    started.action.cookies = cookiesFromSetCookie(
      response.headers.getSetCookie(),
    );
    started.action.database = diffSnapshots(started.before, after);
    started.action.error = null;
    this.finishActive(started.action);
  }

  private async finishFailure(
    started: StartedAction,
    error: unknown,
  ): Promise<void> {
    const after = await snapshotDatabase(this.options.db, this.options.profile);
    started.action.database = diffSnapshots(started.before, after);
    started.action.error = this.redact(errorMessage(error));
    this.finishActive(started.action);
  }

  private async finishDirect(
    started: StartedAction,
    result: unknown,
  ): Promise<void> {
    const after = await snapshotDatabase(this.options.db, this.options.profile);
    started.action.body = observeValue(result);
    started.action.database = diffSnapshots(started.before, after);
    started.action.error = null;
    this.finishActive(started.action);
  }

  private async beginSdk(operation: string): Promise<number> {
    const started = await this.beginAction("browser", "sdk", operation);
    const id = this.nextSdkId++;
    this.pendingSdk.set(id, started);
    return id;
  }

  private async finishSdk(input: SdkEndInput): Promise<void> {
    const started = this.pendingSdk.get(input.id);
    if (!started) throw new Error("Unknown SDK trace action");
    this.pendingSdk.delete(input.id);
    const after = await snapshotDatabase(this.options.db, this.options.profile);
    const cookies = this.options.page
      ? await browserCookies(this.options.page, this.options.origin)
      : {};
    started.action.cookies = cookies;
    started.action.database = diffSnapshots(started.before, after);
    if (input.ok) {
      started.action.sdk = observeValue(input.value);
      started.action.error = null;
    } else {
      const error = input.error ?? {};
      const name =
        typeof error.name === "string" && error.name.length > 0
          ? error.name
          : "Error";
      const message =
        typeof error.message === "string" && error.message.length > 0
          ? error.message
          : "SDK action failed";
      started.action.error = this.redact(message);
      started.action.sdk = observeValue({ error: { name, message } });
    }
    this.finishActive(started.action);
  }

  wrapHttpClient(side: SideId, client: SideClient): SideClient {
    const run = async (
      method: string,
      path: string,
      invoke: () => Promise<Response>,
    ): Promise<Response> => {
      const started = await this.beginAction(side, "http", `${method} ${path}`, {
        method,
        path,
      });
      let response: Response;
      try {
        response = await invoke();
      } catch (error) {
        await this.finishFailure(started, error);
        throw error;
      }
      await this.finishHttp(started, response);
      return response;
    };
    return {
      get(path) {
        return run("GET", path, () => client.get(path));
      },
      post(path, body) {
        return run("POST", path, () => client.post(path, body));
      },
      request(path, init) {
        return run(init.method ?? "GET", path, () => client.request(path, init));
      },
      setCookie(setCookieHeader) {
        client.setCookie(setCookieHeader);
      },
    };
  }

  wrapDirect(
    side: SideId,
    direct: (operation: string, input: object) => Promise<unknown>,
  ): (operation: string, input: object) => Promise<unknown> {
    return async (operation, input) => {
      const started = await this.beginAction(side, "direct", operation);
      let result: unknown;
      try {
        result = await direct(operation, input);
      } catch (error) {
        await this.finishFailure(started, error);
        throw error;
      }
      await this.finishDirect(started, result);
      return result;
    };
  }

  async installSdkCapture(): Promise<void> {
    const page = this.options.page;
    if (!page) {
      throw new Error("SDK capture requires a browser page");
    }
    await page.exposeFunction("__bloodyTraceSdkStart", async (input: unknown) => {
      if (
        !isRecord(input) ||
        typeof input.operation !== "string" ||
        input.operation.length === 0
      ) {
        throw new Error("Invalid SDK trace start");
      }
      const startInput: SdkStartInput = { operation: input.operation };
      return await this.beginSdk(startInput.operation);
    });
    await page.exposeFunction("__bloodyTraceSdkEnd", async (input: unknown) => {
      if (
        !isRecord(input) ||
        typeof input.id !== "number" ||
        typeof input.ok !== "boolean"
      ) {
        throw new Error("Invalid SDK trace end");
      }
      const endInput: SdkEndInput = { id: input.id, ok: input.ok };
      if (input.ok) {
        endInput.value = input.value;
      } else if (isRecord(input.error)) {
        const error: { name?: string; message?: string } = {};
        if (typeof input.error.name === "string") error.name = input.error.name;
        if (typeof input.error.message === "string") {
          error.message = input.error.message;
        }
        endInput.error = error;
      }
      await this.finishSdk(endInput);
    });
    await page.evaluate(() => {
      const g = globalThis as unknown as {
        BetterAuthCompat?: {
          createAuthClient: (options: unknown) => unknown;
        };
        __bloodyTraceSdkStart?: (input: {
          operation: string;
        }) => Promise<number>;
        __bloodyTraceSdkEnd?: (input: unknown) => Promise<void>;
      };
      const sdk = g.BetterAuthCompat;
      if (!sdk || typeof sdk.createAuthClient !== "function") {
        throw new Error("SDK browser bundle is unavailable for trace capture");
      }
      const originalCreate = sdk.createAuthClient.bind(sdk);
      const invoke = async (
        fn: (...args: unknown[]) => unknown,
        thisArg: unknown,
        args: unknown[],
        operation: string,
      ): Promise<unknown> => {
        const start = g.__bloodyTraceSdkStart;
        const end = g.__bloodyTraceSdkEnd;
        let id: number | undefined;
        if (start) id = await start({ operation });
        try {
          const result = await Reflect.apply(fn, thisArg, args);
          if (end && id !== undefined) {
            await end({ id, ok: true, value: result });
          }
          return result;
        } catch (error) {
          if (end && id !== undefined) {
            const failure = error as {
              name?: unknown;
              message?: unknown;
            };
            await end({
              id,
              ok: false,
              error: {
                name:
                  typeof failure?.name === "string"
                    ? failure.name
                    : "Error",
                message:
                  typeof failure?.message === "string"
                    ? failure.message
                    : String(error),
              },
            });
          }
          throw error;
        }
      };
      const wrap = (target: unknown, path: string[], owner: unknown): unknown => {
        if (
          target === null ||
          (typeof target !== "object" && typeof target !== "function")
        ) {
          return target;
        }
        if (typeof target === "function") {
          return new Proxy(target, {
            apply(fn, _thisArg, args) {
              return invoke(
                fn as (...callArgs: unknown[]) => unknown,
                owner ?? fn,
                args,
                path.join("."),
              );
            },
            get(fn, property, receiver) {
              if (typeof property !== "string") {
                return Reflect.get(fn, property, receiver);
              }
              const value = Reflect.get(fn, property, fn);
              if (
                typeof value === "function" ||
                (value !== null && typeof value === "object")
              ) {
                return wrap(value, [...path, property], fn);
              }
              return value;
            },
          });
        }
        return new Proxy(target as object, {
          get(obj, property, receiver) {
            if (typeof property !== "string") {
              return Reflect.get(obj, property, receiver);
            }
            const value = Reflect.get(obj, property, obj);
            if (
              typeof value === "function" ||
              (value !== null && typeof value === "object")
            ) {
              return wrap(value, [...path, property], obj);
            }
            return value;
          },
        });
      };
      const wrappedSdk = Object.create(sdk) as typeof sdk;
      Object.defineProperty(wrappedSdk, "createAuthClient", {
        value: (options: unknown) => wrap(originalCreate(options), [], undefined),
        enumerable: true,
        configurable: true,
        writable: true,
      });
      g.BetterAuthCompat = wrappedSdk;
    });
  }

  observeEffect(peer: SideId, event: PeerEffectEvent): void {
    this.effectSequence += 1;
    const actionIndex =
      this.activeActionIndex ?? this.actions.length;
    if (event.kind === "hook") {
      const entry: HookEffect = {
        name: event.name,
        peer,
        sequence: this.effectSequence,
        actionIndex,
      };
      if (event.data !== undefined) entry.data = event.data;
      this.hooks.push(entry);
      return;
    }
    const entry: DeliveryEffect = {
      name: event.name,
      channel: event.channel,
      target: event.target,
      url: event.url,
      peer,
      sequence: this.effectSequence,
      actionIndex,
    };
    if (event.data !== undefined) entry.data = event.data;
    this.deliveries.push(entry);
  }

  async snapshot(): Promise<Trace> {
    const database = await snapshotDatabase(this.options.db, this.options.profile);
    const cookies = this.options.page
      ? await browserCookies(this.options.page, this.options.origin)
      : {};
    const trace: Trace = {
      actions: this.actions,
      final: { cookies, database },
      effects: { hooks: this.hooks, deliveries: this.deliveries },
      normalization: createNormalization(),
      environment: { databaseUrl: this.options.databaseUrl },
    };
    return structuredClone(trace);
  }
}

export function createPairRecorder(options: RecorderOptions): PairRecorder {
  return new Recorder(options);
}

const pairRecorders = new WeakMap<Pair, PairRecorder>();

export function attachPairRecorder(pair: Pair, recorder: PairRecorder): void {
  pairRecorders.set(pair, recorder);
}

export async function record(pair: Pair): Promise<Trace> {
  if (typeof pair !== "object" || pair === null) {
    throw new TypeError("record requires a Pair");
  }
  const recorder = pairRecorders.get(pair);
  if (!recorder) {
    throw new Error("Pair has no trace recorder");
  }
  return await recorder.snapshot();
}

type CompareMaps = {
  controlToOther: Map<string, string>;
  otherToControl: Map<string, string>;
};

type CompareState = {
  normalization: Normalization;
  maps: CompareMaps;
};

function matchesPattern(pattern: string, path: readonly string[]): boolean {
  const parts = pattern.split("/").filter((part) => part.length > 0);
  const memo = new Map<string, boolean>();
  const match = (patternIndex: number, pathIndex: number): boolean => {
    const key = `${patternIndex}:${pathIndex}`;
    const cached = memo.get(key);
    if (cached !== undefined) return cached;
    let result = false;
    if (patternIndex === parts.length) {
      result = pathIndex === path.length;
    } else if (parts[patternIndex] === "**") {
      result =
        match(patternIndex + 1, pathIndex) ||
        (pathIndex < path.length && match(patternIndex, pathIndex + 1));
    } else if (
      pathIndex < path.length &&
      (parts[patternIndex] === "*" || parts[patternIndex] === path[pathIndex])
    ) {
      result = match(patternIndex + 1, pathIndex + 1);
    }
    memo.set(key, result);
    return result;
  };
  return match(0, 0);
}

function isRandomPath(path: readonly string[], normalization: Normalization): boolean {
  return normalization.random.some((pattern) => matchesPattern(pattern, path));
}

function dateRuleFor(
  path: readonly string[],
  normalization: Normalization,
): DateRule | null {
  for (const rule of normalization.dates) {
    if (matchesPattern(rule.pattern, path)) return rule;
  }
  return null;
}

function urlRuleFor(
  path: readonly string[],
  normalization: Normalization,
): UrlRule | null {
  for (const rule of normalization.urls) {
    if (matchesPattern(rule.pattern, path)) return rule;
  }
  return null;
}

function actionIndexFor(path: readonly string[]): number | null {
  if (
    path.length >= 2 &&
    path[0] === "actions" &&
    path[1] !== undefined &&
    /^\d+$/.test(path[1])
  ) {
    return Number(path[1]);
  }
  return null;
}

function pushDifference(
  differences: Difference[],
  path: readonly string[],
  kind: string,
  detail: string,
): void {
  differences.push({
    action: actionIndexFor(path),
    path: path.join("/"),
    kind,
    detail,
  });
}

function describeType(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (value instanceof Date) return "date";
  return typeof value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof Date)
  );
}

function randomKey(value: string | number): string {
  return `${typeof value}:${String(value)}`;
}

function parseDateValue(value: unknown): number {
  if (value instanceof Date) return value.getTime();
  if (typeof value === "string") return Date.parse(value);
  if (typeof value === "number") return value;
  return Number.NaN;
}

function isUnorderedDatabaseArray(path: readonly string[]): boolean {
  if (
    path.length === 5 &&
    path[0] === "final" &&
    path[1] === "database" &&
    path[2] === "tables" &&
    path[4] === "rows"
  ) {
    return true;
  }
  return (
    path.length === 4 &&
    path[0] === "actions" &&
    path[2] === "database" &&
    (path[3] === "added" ||
      path[3] === "removed" ||
      path[3] === "changed")
  );
}

function isFieldPresencePath(path: readonly string[]): boolean {
  return (
    path.length >= 2 &&
    path[path.length - 1] === "fields" &&
    (path[path.length - 2] === "body" || path[path.length - 2] === "sdk")
  );
}

function compareFieldPresence(
  control: readonly string[],
  other: readonly string[],
  path: readonly string[],
  differences: Difference[],
): void {
  const controlSet = new Set(control);
  const otherSet = new Set(other);
  for (const field of [...controlSet].sort()) {
    if (!otherSet.has(field)) {
      pushDifference(
        differences,
        [...path, field],
        "missing-field",
        "field missing from presence list",
      );
    }
  }
  for (const field of [...otherSet].sort()) {
    if (!controlSet.has(field)) {
      pushDifference(
        differences,
        [...path, field],
        "extra-field",
        "field present only in other",
      );
    }
  }
}

function compareUnorderedArray(
  control: readonly unknown[],
  other: readonly unknown[],
  path: readonly string[],
  state: CompareState,
  differences: Difference[],
): void {
  const matchedControl = new Set<number>();
  const matchedOther = new Set<number>();
  for (let controlIndex = 0; controlIndex < control.length; controlIndex++) {
    for (let otherIndex = 0; otherIndex < other.length; otherIndex++) {
      if (matchedOther.has(otherIndex)) continue;
      const trial = trialCompare(
        control[controlIndex],
        other[otherIndex],
        [...path, String(controlIndex)],
        state,
      );
      if (trial.differences.length === 0) {
        state.maps = trial.maps;
        matchedControl.add(controlIndex);
        matchedOther.add(otherIndex);
        break;
      }
    }
  }
  const remainingControl: number[] = [];
  for (let index = 0; index < control.length; index++) {
    if (!matchedControl.has(index)) remainingControl.push(index);
  }
  const remainingOther: number[] = [];
  for (let index = 0; index < other.length; index++) {
    if (!matchedOther.has(index)) remainingOther.push(index);
  }
  while (remainingControl.length > 0 && remainingOther.length > 0) {
    let best: {
      controlIndex: number;
      otherIndex: number;
      count: number;
    } | null = null;
    for (const controlIndex of remainingControl) {
      for (const otherIndex of remainingOther) {
        const trial = trialCompare(
          control[controlIndex],
          other[otherIndex],
          [...path, String(controlIndex)],
          state,
        );
        if (!best || trial.differences.length < best.count) {
          best = {
            controlIndex,
            otherIndex,
            count: trial.differences.length,
          };
        }
      }
    }
    if (!best) break;
    compareValue(
      control[best.controlIndex],
      other[best.otherIndex],
      [...path, String(best.controlIndex)],
      state,
      differences,
    );
    remainingControl.splice(remainingControl.indexOf(best.controlIndex), 1);
    remainingOther.splice(remainingOther.indexOf(best.otherIndex), 1);
  }
  for (const controlIndex of remainingControl) {
    pushDifference(
      differences,
      [...path, String(controlIndex)],
      "missing-row",
      "database row missing in other",
    );
  }
  for (const otherIndex of remainingOther) {
    pushDifference(
      differences,
      [...path, String(otherIndex)],
      "extra-row",
      "unexpected database row in other",
    );
  }
}

function compareRandomScalar(
  control: unknown,
  other: unknown,
  path: readonly string[],
  state: CompareState,
  differences: Difference[],
): void {
  if (
    control === null ||
    control === undefined ||
    other === null ||
    other === undefined
  ) {
    if (control !== other) {
      pushDifference(
        differences,
        path,
        "identity",
        "identifier presence differs",
      );
    }
    return;
  }
  if (typeof control !== "string" && typeof control !== "number") {
    pushDifference(differences, path, "value", "value differs");
    return;
  }
  if (typeof other !== typeof control) {
    pushDifference(differences, path, "identity", "identifier type differs");
    return;
  }
  if (control === "" || other === "") {
    if (control !== other) {
      pushDifference(differences, path, "identity", "identifier differs");
    }
    return;
  }
  const controlKey = randomKey(control);
  const otherKey = randomKey(other as string | number);
  const expected = state.maps.controlToOther.get(controlKey);
  if (expected !== undefined) {
    if (expected !== otherKey) {
      pushDifference(
        differences,
        path,
        "identity",
        "identifier relationship differs",
      );
    }
    return;
  }
  const previousControl = state.maps.otherToControl.get(otherKey);
  if (previousControl !== undefined && previousControl !== controlKey) {
    pushDifference(
      differences,
      path,
      "identity",
      "identifier reused for a different value",
    );
    return;
  }
  state.maps.controlToOther.set(controlKey, otherKey);
  state.maps.otherToControl.set(otherKey, controlKey);
}

function compareUrlValue(
  control: unknown,
  other: unknown,
  path: readonly string[],
  rule: UrlRule,
  state: CompareState,
  differences: Difference[],
): void {
  if (typeof control !== "string" || typeof other !== "string") {
    if (typeof control !== typeof other) {
      pushDifference(
        differences,
        path,
        "type",
        `type changed from ${describeType(control)} to ${describeType(other)}`,
      );
    } else {
      pushDifference(differences, path, "url", "url value differs");
    }
    return;
  }
  let controlUrl: URL;
  let otherUrl: URL;
  try {
    controlUrl = new URL(control);
    otherUrl = new URL(other);
  } catch {
    pushDifference(differences, path, "url", "url value is invalid");
    return;
  }
  if (
    controlUrl.protocol !== otherUrl.protocol ||
    controlUrl.host !== otherUrl.host ||
    controlUrl.pathname !== otherUrl.pathname ||
    controlUrl.hash !== otherUrl.hash
  ) {
    pushDifference(differences, path, "url", "url destination differs");
    return;
  }
  const controlParams = [...controlUrl.searchParams.entries()];
  const otherParams = [...otherUrl.searchParams.entries()];
  const names = [
    ...new Set([
      ...controlParams.map(([name]) => name),
      ...otherParams.map(([name]) => name),
    ]),
  ].sort();
  for (const name of names) {
    const controlValues = controlParams
      .filter(([candidate]) => candidate === name)
      .map(([, value]) => value);
    const otherValues = otherParams
      .filter(([candidate]) => candidate === name)
      .map(([, value]) => value);
    if (controlValues.length !== otherValues.length) {
      pushDifference(
        differences,
        [...path, `query:${name}`],
        "query",
        "query parameter presence differs",
      );
      continue;
    }
    const random = rule.randomQueryParams.includes(name);
    for (let index = 0; index < controlValues.length; index++) {
      const queryPath = [...path, `query:${name}`];
      if (random) {
        compareRandomScalar(
          controlValues[index],
          otherValues[index],
          queryPath,
          state,
          differences,
        );
      } else {
        compareValue(
          controlValues[index],
          otherValues[index],
          queryPath,
          state,
          differences,
        );
      }
    }
  }
}

function trialCompare(
  control: unknown,
  other: unknown,
  path: readonly string[],
  state: CompareState,
): { differences: Difference[]; maps: CompareMaps } {
  const maps: CompareMaps = {
    controlToOther: new Map(state.maps.controlToOther),
    otherToControl: new Map(state.maps.otherToControl),
  };
  const differences: Difference[] = [];
  compareValue(
    control,
    other,
    path,
    { normalization: state.normalization, maps },
    differences,
  );
  return { differences, maps };
}

function compareValue(
  control: unknown,
  other: unknown,
  path: readonly string[],
  state: CompareState,
  differences: Difference[],
): void {
  if (Object.is(control, other)) return;

  if (
    Array.isArray(control) &&
    Array.isArray(other) &&
    isFieldPresencePath(path) &&
    control.every((entry) => typeof entry === "string") &&
    other.every((entry) => typeof entry === "string")
  ) {
    compareFieldPresence(
      control as string[],
      other as string[],
      path,
      differences,
    );
    return;
  }

  if (Array.isArray(control) && Array.isArray(other)) {
    if (isUnorderedDatabaseArray(path)) {
      compareUnorderedArray(control, other, path, state, differences);
      return;
    }
    if (control.length !== other.length) {
      pushDifference(
        differences,
        path,
        "length",
        `array length differs: expected ${control.length}, got ${other.length}`,
      );
    }
    const shared = Math.min(control.length, other.length);
    for (let index = 0; index < shared; index++) {
      compareValue(
        control[index],
        other[index],
        [...path, String(index)],
        state,
        differences,
      );
    }
    return;
  }

  if (isPlainObject(control) && isPlainObject(other)) {
    const controlKeys = Object.keys(control).sort();
    const otherKeys = Object.keys(other).sort();
    const controlSet = new Set(controlKeys);
    const otherSet = new Set(otherKeys);
    for (const key of controlKeys) {
      if (!otherSet.has(key)) {
        pushDifference(
          differences,
          [...path, key],
          "missing-field",
          "field missing in other",
        );
      }
    }
    for (const key of otherKeys) {
      if (!controlSet.has(key)) {
        pushDifference(
          differences,
          [...path, key],
          "extra-field",
          "unexpected field in other",
        );
      }
    }
    for (const key of controlKeys) {
      if (!otherSet.has(key)) continue;
      compareValue(control[key], other[key], [...path, key], state, differences);
    }
    return;
  }

  if (isPlainObject(control) || isPlainObject(other)) {
    pushDifference(
      differences,
      path,
      "type",
      `type changed from ${describeType(control)} to ${describeType(other)}`,
    );
    return;
  }

  const urlRule = urlRuleFor(path, state.normalization);
  if (urlRule) {
    compareUrlValue(control, other, path, urlRule, state, differences);
    return;
  }

  if (isRandomPath(path, state.normalization)) {
    compareRandomScalar(control, other, path, state, differences);
    return;
  }

  const dateRule = dateRuleFor(path, state.normalization);
  if (dateRule) {
    if (control === null || control === undefined || other === null || other === undefined) {
      pushDifference(differences, path, "date", "date presence differs");
      return;
    }
    const controlTime = parseDateValue(control);
    const otherTime = parseDateValue(other);
    if (!Number.isFinite(controlTime) || !Number.isFinite(otherTime)) {
      pushDifference(differences, path, "date", "date value is invalid");
      return;
    }
    if (Math.abs(controlTime - otherTime) > dateRule.toleranceMs) {
      pushDifference(
        differences,
        path,
        "date",
        `date outside allowed offset of ${dateRule.toleranceMs}ms`,
      );
    }
    return;
  }

  if (typeof control === "number" && typeof other === "number") {
    if (path[path.length - 1] === "status") {
      pushDifference(
        differences,
        path,
        "status",
        `status differs: expected ${control}, got ${other}`,
      );
    } else {
      pushDifference(differences, path, "value", "value differs");
    }
    return;
  }

  if (typeof control !== typeof other) {
    pushDifference(
      differences,
      path,
      "type",
      `type changed from ${describeType(control)} to ${describeType(other)}`,
    );
    return;
  }

  pushDifference(differences, path, "value", "value differs");
}

export function compare(control: Trace, other: Trace): Difference[] {
  if (!isRecord(control) || !isRecord(other)) {
    throw new TypeError("compare requires two traces");
  }
  const normalization = control.normalization;
  if (
    !isRecord(normalization) ||
    !Array.isArray(normalization.random) ||
    !Array.isArray(normalization.dates) ||
    !Array.isArray(normalization.urls)
  ) {
    throw new TypeError("control trace has invalid normalization");
  }
  const differences: Difference[] = [];
  const state: CompareState = {
    normalization,
    maps: {
      controlToOther: new Map<string, string>(),
      otherToControl: new Map<string, string>(),
    },
  };
  const controlRoot = {
    actions: control.actions,
    effects: control.effects,
    final: control.final,
  };
  const otherRoot = {
    actions: other.actions,
    effects: other.effects,
    final: other.final,
  };
  compareValue(controlRoot, otherRoot, [], state, differences);
  return differences;
}
