import { randomBytes } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";
import type { BrowserContext, Page } from "playwright";
import { Pool } from "pg";
import { it } from "bun:test";
import { startBlood, type BloodHostMode } from "./blood.js";
import { getSharedBrowser } from "./browser-runtime.js";
import { withPairingScope } from "./ownership.js";
import { withDatabase } from "./database.js";
import {
  migrateReference,
  referenceMigrationCacheKey,
  startReference,
  type Peer,
} from "./peer.js";
import {
  parseSyntheticKeys,
  withOrigin,
  type Profile,
  type SyntheticKeys,
} from "./profile.js";
import {
  startProxy,
  type ProxyRequest,
  type SideClient,
  type SideId,
  type TestProxy,
} from "./proxy.js";
import type { HostMode, PairingLabel } from "./report.js";
import { resolveCompatSdkEntry } from "./reference.js";
import {
  attachPairRecorder,
  createPairRecorder,
  type PairRecorder,
} from "./trace.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PROFILES_ROOT = resolve(COMPAT_ROOT, "profiles");
const SCENARIO_TIMEOUT_MS = 120_000;
const ALL_MODE_SCENARIO_TIMEOUT_MS = 480_000;
const BASELINE_CASE_STEMS = new Set(["control", "transport", "trace"]);
if (!process.env.BLOODY_PAIR_MODE && process.env.BLOOD_PAIR_MODE) {
  process.env.BLOODY_PAIR_MODE = process.env.BLOOD_PAIR_MODE;
}

export type Side = SideClient & {
  direct(operation: string, input: object): Promise<unknown>;
};

export type Pairing = {
  a: "upstream" | "blood";
  b: "upstream" | "blood";
  bloodMode?: BloodHostMode;
};

export type Pair = {
  profile: Profile;
  pairing: Pairing;
  urls: { a: string; b: string };
  a: Side;
  b: Side;
  db: Pool;
  page: import("playwright").Page;
  route(side: Side): Promise<void>;
  requests: readonly ProxyRequest[];
  /// Restart both hosts with a rotated key ring (new current key plus the
  /// previous key retained), keeping the same proxy origins, database and
  /// stable side clients. Used to prove artifacts independent of the key ring
  /// (such as verification rows) survive key rotation.
  rotateKeys(): Promise<Profile>;
};

let sdkBundlePromise: Promise<string> | null = null;
const sidePairs = new WeakMap<Side, Pair>();

export function pairForSide(side: Side): Pair | undefined {
  return sidePairs.get(side);
}

function isProfile(value: unknown): value is Profile {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<Profile>;
  return (
    typeof candidate.id === "string" &&
    typeof candidate.origin === "string" &&
    typeof candidate.basePath === "string" &&
    typeof candidate.schema === "string" &&
    typeof candidate.keys?.secret === "string" &&
    typeof candidate.options === "object" &&
    candidate.options !== null &&
    typeof candidate.fixture === "function"
  );
}

function callingCasePath(): string {
  const stack = new Error().stack ?? "";
  const pairPath = fileURLToPath(import.meta.url);
  const harnessRoot = `${resolve(COMPAT_ROOT, "harness")}/`;
  for (const line of stack.split("\n").slice(1)) {
    const match = line.match(
      /(?:file:\/\/)?(\/[^()\s]+\.(?:ts|mts|cts|js|mjs|cjs))(?::\d+:\d+)?/,
    );
    const path = match?.[1];
    if (!path) continue;
    if (path === pairPath || path.startsWith(harnessRoot)) continue;
    return path;
  }
  throw new Error("scenario could not determine the calling case file");
}

function profileExport(module: Record<string, unknown>, stem: string): Profile {
  const camelStem = stem.replace(
    /[^a-zA-Z0-9]+(.)?/g,
    (_match, next: string | undefined) => (next ? next.toUpperCase() : ""),
  );
  const preferred = [
    module[`${camelStem}Profile`],
    module.defaultProfile,
    module.profile,
    module.default,
  ];
  for (const value of preferred) {
    if (isProfile(value)) return value;
  }
  for (const [name, value] of Object.entries(module)) {
    if (name.endsWith("Profile") && isProfile(value)) return value;
  }
  throw new Error(`Profile module for ${stem} does not export a Profile`);
}

export async function profileForCase(casePath: string): Promise<Profile> {
  const file = basename(casePath);
  const stem = file
    .replace(/\.(?:test|spec)\.[^.]+$/, "")
    .replace(/\.[^.]+$/, "");
  const candidate = resolve(PROFILES_ROOT, `${stem}.ts`);
  if (existsSync(candidate)) {
    const module = (await import(pathToFileURL(candidate).href)) as Record<
      string,
      unknown
    >;
    return profileExport(module, stem);
  }
  if (!BASELINE_CASE_STEMS.has(stem)) {
    throw new Error(
      `Missing scenario profile for case "${stem}": expected ${candidate}`,
    );
  }
  const module = (await import("../profiles/default.js")) as Record<
    string,
    unknown
  >;
  return profileExport(module, "default");
}

export async function loadSdkBundle(): Promise<string> {
  if (!sdkBundlePromise) {
    sdkBundlePromise = (async () => {
      const prebundledPath = process.env.BLOODY_SDK_BUNDLE_PATH?.trim();
      if (prebundledPath && existsSync(prebundledPath)) {
        return readFileSync(prebundledPath, "utf8");
      }
      const sdkEntry = await resolveCompatSdkEntry("better-auth/client");
      const result = await build({
        entryPoints: [sdkEntry],
        bundle: true,
        format: "iife",
        globalName: "BetterAuthCompat",
        platform: "browser",
        write: false,
        define: { "process.env.NODE_ENV": '"test"' },
      });
      if (result.errors.length > 0) {
        throw new Error(
          `SDK browser bundle failed: ${result.errors.map((error) => error.text).join("; ")}`,
        );
      }
      const output = result.outputFiles?.[0];
      if (!output) {
        throw new Error("SDK browser bundle produced no output");
      }
      return output.text;
    })();
  }
  return sdkBundlePromise;
}

export type PairMode = "control" | "all";

function pairMode(): PairMode {
  const mode = process.env.BLOODY_PAIR_MODE;
  if (mode === undefined || mode === "" || mode === "all") return "all";
  if (mode === "control") return "control";
  throw new Error(`Unsupported BLOODY_PAIR_MODE: ${mode}`);
}

function pairingsForMode(mode: PairMode): Pairing[] {
  if (mode === "control") {
    return [{ a: "upstream", b: "upstream" }];
  }
  return [
    { a: "upstream", b: "upstream" },
    { a: "blood", b: "blood", bloodMode: "embedded" },
    { a: "blood", b: "blood", bloodMode: "standalone" },
    { a: "upstream", b: "blood", bloodMode: "embedded" },
    { a: "upstream", b: "blood", bloodMode: "standalone" },
    { a: "blood", b: "upstream", bloodMode: "embedded" },
    { a: "blood", b: "upstream", bloodMode: "standalone" },
  ];
}

async function startSide(
  side: "upstream" | "blood",
  hostMode: BloodHostMode | undefined,
  profile: Profile,
  url: string,
): Promise<Peer> {
  if (side === "upstream") {
    return await startReference(profile, url);
  }
  if (hostMode === undefined) {
    throw new Error("Blood pairing requires an explicit host mode");
  }
  return await startBlood(hostMode, profile, url);
}

type CaseTraits = {
  usesBrowser: boolean;
  usesRecorder: boolean;
};

const passiveRecorder: PairRecorder = {
  wrapHttpClient(_side, client) {
    return client;
  },
  wrapDirect(_side, direct) {
    return direct;
  },
  async installSdkCapture() {},
  observeEffect() {},
  async snapshot() {
    throw new Error("Pair has no trace recorder");
  },
};

const caseTraitsCache = new Map<string, CaseTraits>();

// Source detection is intentionally conservative; if a future case uses the
// page or trace recorder through an unrecognized helper, Pair.page throws and
// record(pair) fails loudly instead of silently weakening coverage.
function caseTraits(casePath: string): CaseTraits {
  const cached = caseTraitsCache.get(casePath);
  if (cached) return cached;
  let source = "";
  try {
    source = readFileSync(casePath, "utf8");
  } catch {
    // Unknown source: stay conservative and assume browser and trace use.
    const fallback = { usesBrowser: true, usesRecorder: true };
    caseTraitsCache.set(casePath, fallback);
    return fallback;
  }
  const usesBrowser =
    /\b(?:s|pair)\.page\b/.test(source) ||
    source.includes("harness/browser.js") ||
    source.includes("browser/vanilla.js") ||
    /\brunSdk\s*\(/.test(source);
  const usesRecorder =
    source.includes("harness/trace.js") && /\brecord\s*\(/.test(source);
  const traits = { usesBrowser, usesRecorder };
  caseTraitsCache.set(casePath, traits);
  return traits;
}

function pairingConcurrency(): number {
  const raw = process.env.BLOODY_PAIR_CONCURRENCY;
  if (raw === undefined || raw === "") return 2;
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Unsupported BLOODY_PAIR_CONCURRENCY: ${raw}`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`Unsupported BLOODY_PAIR_CONCURRENCY: ${raw}`);
  }
  return parsed;
}

const SAFE_LEDGER_PROFILE_ID = /^[A-Za-z0-9._-]{1,64}$/;

function pairingMetadata(pairing: Pairing): {
  host: HostMode;
  label: PairingLabel;
} {
  if (pairing.a === "upstream" && pairing.b === "upstream") {
    return { host: "upstream", label: "upstream/upstream" };
  }
  const host: HostMode = pairing.bloodMode ?? "embedded";
  if (pairing.a === "blood" && pairing.b === "blood") {
    return { host, label: `blood/blood:${host}` };
  }
  if (pairing.a === "upstream" && pairing.b === "blood") {
    return { host, label: `upstream/blood:${host}` };
  }
  return { host, label: `blood/upstream:${host}` };
}

function normalizeLedgerCaseFile(casePath: string | undefined): string {
  if (!casePath) return "compat/cases/unknown.test.ts";
  const rel = relative(COMPAT_ROOT, resolve(casePath)).replaceAll("\\", "/");
  if (rel.startsWith("cases/") && !rel.includes("..")) {
    return `compat/${rel}`;
  }
  return "compat/cases/unknown.test.ts";
}

function recordPairingObservation(
  casePath: string | undefined,
  profileId: string,
  pairing: Pairing,
  passed: boolean,
): void {
  const ledgerDir = process.env.BLOODY_PAIR_LEDGER_DIR;
  if (!ledgerDir) return;
  const meta = pairingMetadata(pairing);
  const safeProfile = SAFE_LEDGER_PROFILE_ID.test(profileId)
    ? profileId
    : "redacted-profile";
  const entry = JSON.stringify({
    caseFile: normalizeLedgerCaseFile(casePath),
    profileId: safeProfile,
    host: meta.host,
    pairing: meta.label,
    passed,
  });
  try {
    appendFileSync(
      resolve(ledgerDir, `worker-${process.pid}.ndjson`),
      `${entry}\n`,
      { encoding: "utf8", mode: 0o600 },
    );
  } catch {
    // Best-effort ledger emission must never interfere with test assertions.
  }
}

async function runScenario(
  profile: Profile,
  run: (s: Pair) => Promise<void>,
  options: { mode?: PairMode; casePath?: string } = {},
): Promise<void> {
  const pairings = pairingsForMode(options.mode ?? pairMode());
  const traits = options.casePath
    ? caseTraits(options.casePath)
    : { usesBrowser: true, usesRecorder: true };
  const concurrency = Math.max(
    1,
    Math.min(pairingConcurrency(), pairings.length),
  );
  const callbackSource = Function.prototype.toString.call(run);
  const usesRecorder =
    traits.usesRecorder &&
    (/\brecord\s*\(|\.record\)\s*\(/.test(callbackSource) ||
      /\bwaitFor\w*\s*\(/.test(callbackSource) ||
      /\bhookEffects\s*\(/.test(callbackSource));
  if (concurrency <= 1) {
    for (const pairing of pairings) {
      await runPairing(
        profile,
        pairing,
        run,
        traits.usesBrowser,
        usesRecorder,
        options.casePath,
      );
    }
    return;
  }
  let next = 0;
  let failed = false;
  let firstError: unknown;
  const workers = Array.from({ length: concurrency }, async () => {
    for (;;) {
      if (failed) return;
      const index = next++;
      if (index >= pairings.length) return;
      try {
        await runPairing(
          profile,
          pairings[index]!,
          run,
          traits.usesBrowser,
          usesRecorder,
          options.casePath,
        );
      } catch (error) {
        if (!failed) {
          failed = true;
          firstError = error;
        }
        return;
      }
    }
  });
  await Promise.all(workers);
  if (failed) throw firstError;
}

async function runPairing(
  profile: Profile,
  pairing: Pairing,
  run: (s: Pair) => Promise<void>,
  usesBrowser: boolean,
  usesRecorder: boolean,
  casePath?: string,
): Promise<void> {
  const proxy: TestProxy = await startProxy({
    origin: `http://${profile.proxyHost ?? "127.0.0.1"}:0`,
    basePath: profile.basePath,
  });
  let runProfile = withOrigin(profile, proxy.url);
  const templateKey = referenceMigrationCacheKey(profile);
  const pairingId = randomBytes(8).toString("hex");
  if (runProfile.secondaryStorage !== undefined) {
    const basePrefix = runProfile.secondaryStorage.keyPrefix ?? "better-auth:";
    runProfile = {
      ...runProfile,
      secondaryStorage: {
        ...runProfile.secondaryStorage,
        keyPrefix: `${basePrefix}${pairingId}:`,
      },
    };
  }
  let failed = false;
  let runError: unknown;
  try {
    await withDatabase(
      async (url) =>
        await withPairingScope(pairingId, async () => {
        let db: Pool | null = null;
        let context: BrowserContext | null = null;
        const effectUnsubscribes: Array<() => void> = [];
        let bodyFailed = false;
        let bodyError: unknown;
        try {
          const [resA, resB] = await Promise.allSettled([
            startSide(pairing.a, pairing.bloodMode, runProfile, url),
            startSide(pairing.b, pairing.bloodMode, runProfile, url),
          ]);
          if (resA.status === "rejected" || resB.status === "rejected") {
            if (resA.status === "fulfilled") {
              await resA.value.close().catch(() => {});
            }
            if (resB.status === "fulfilled") {
              await resB.value.close().catch(() => {});
            }
            throw resA.status === "rejected"
              ? resA.reason
              : (resB as PromiseRejectedResult).reason;
          }
          let peerA = resA.value;
          let peerB = resB.value;
          proxy.setUpstreams({ a: peerA.url, b: peerB.url });

          db = new Pool({ connectionString: url, max: 3 });
          db.on("error", () => {});
          let page: Page | undefined;
          if (usesBrowser) {
            const browser = await getSharedBrowser();
            context = await browser.newContext({ ignoreHTTPSErrors: true });
            page = await context.newPage();
            const cdp = await context.newCDPSession(page);
            await cdp.send("Network.setCacheDisabled", { cacheDisabled: true });
            await page.route(
              `${runProfile.origin}/__bloody_harness__`,
              (route) =>
                route.fulfill({
                  status: 200,
                  contentType: "text/html",
                  body: "<!doctype html><html><body></body></html>",
                }),
            );
            await page.goto(`${runProfile.origin}/__bloody_harness__`);
            await page.addScriptTag({ content: await loadSdkBundle() });
          }

          const recorder = usesRecorder
            ? createPairRecorder({
                profile: runProfile,
                databaseUrl: url,
                db,
                ...(page ? { page } : {}),
                origin: runProfile.origin,
              })
            : passiveRecorder;
          if (page && usesRecorder) await recorder.installSdkCapture();
          effectUnsubscribes.push(
            peerA.onEffect((event) => recorder.observeEffect("a", event)),
            peerB.onEffect((event) => recorder.observeEffect("b", event)),
          );

          const sideA: Side = {
            ...recorder.wrapHttpClient("a", proxy.side("a")),
            direct: recorder.wrapDirect("a", (operation, input) =>
              peerA.direct(operation, input),
            ),
          };
          const sideB: Side = {
            ...recorder.wrapHttpClient("b", proxy.side("b")),
            direct: recorder.wrapDirect("b", (operation, input) =>
              peerB.direct(operation, input),
            ),
          };
          const sideIds = new Map<Side, SideId>([
            [sideA, "a"],
            [sideB, "b"],
          ]);
          const pair: Pair = {
            profile: runProfile,
            pairing: { ...pairing },
            urls: { a: peerA.url, b: peerB.url },
            a: sideA,
            b: sideB,
            db,
            get page() {
              if (!page) {
                throw new Error(
                  "Pair.page is unavailable for this non-browser scenario",
                );
              }
              return page;
            },
            async route(side) {
              const id = sideIds.get(side);
              if (!id) {
                throw new Error("route requires one of the pair's sides");
              }
              proxy.route(id);
            },
            requests: proxy.requests,
            async rotateKeys() {
              const oldKeys = parseSyntheticKeys(runProfile.keys, "Profile");
              const newSecret = randomBytes(32).toString("base64url");
              let nextKeys: SyntheticKeys;
              if (oldKeys.version !== undefined) {
                nextKeys = {
                  secret: newSecret,
                  version: oldKeys.version + 1,
                  previous: [
                    { version: oldKeys.version, secret: oldKeys.secret },
                    ...(oldKeys.previous ?? []),
                  ],
                  ...(oldKeys.legacySecret !== undefined
                    ? { legacySecret: oldKeys.legacySecret }
                    : {}),
                };
              } else {
                nextKeys = {
                  secret: newSecret,
                  version: 1,
                  previous: [{ version: 0, secret: oldKeys.secret }],
                  legacySecret: oldKeys.secret,
                };
              }
              const rotated: Profile = { ...runProfile, keys: nextKeys };
              const [nextResA, nextResB] = await Promise.allSettled([
                startSide(pairing.a, pairing.bloodMode, rotated, url),
                startSide(pairing.b, pairing.bloodMode, rotated, url),
              ]);
              if (
                nextResA.status === "rejected" ||
                nextResB.status === "rejected"
              ) {
                if (nextResA.status === "fulfilled") {
                  await nextResA.value.close().catch(() => {});
                }
                if (nextResB.status === "fulfilled") {
                  await nextResB.value.close().catch(() => {});
                }
                throw nextResA.status === "rejected"
                  ? nextResA.reason
                  : (nextResB as PromiseRejectedResult).reason;
              }
              const nextA = nextResA.value;
              const nextB = nextResB.value;
              const previousA = peerA;
              const previousB = peerB;
              peerA = nextA;
              peerB = nextB;
              runProfile = rotated;
              pair.profile = rotated;
              pair.urls.a = nextA.url;
              pair.urls.b = nextB.url;
              effectUnsubscribes.push(
                nextA.onEffect((event) => recorder.observeEffect("a", event)),
                nextB.onEffect((event) => recorder.observeEffect("b", event)),
              );
              proxy.setUpstreams({ a: nextA.url, b: nextB.url });
              await Promise.all([
                previousA.close().catch(() => {}),
                previousB.close().catch(() => {}),
              ]);
              return rotated;
            },
          };
          attachPairRecorder(pair, recorder);
          sidePairs.set(pair.a, pair);
          sidePairs.set(pair.b, pair);
          await run(pair);
        } catch (error) {
          bodyFailed = true;
          bodyError = error;
        }

        const cleanupErrors: unknown[] = [];
        for (const unsubscribe of effectUnsubscribes.splice(0).reverse()) {
          try {
            unsubscribe();
          } catch (error) {
            cleanupErrors.push(error);
          }
        }
        if (context) {
          try {
            await context.close();
          } catch (error) {
            cleanupErrors.push(error);
          }
        }
        if (db) {
          try {
            await db.end();
          } catch (error) {
            cleanupErrors.push(error);
          }
        }
        if (cleanupErrors.length > 0) {
          const message = cleanupErrors
            .map((error) =>
              error instanceof Error ? error.message : String(error),
            )
            .join("; ");
          throw new Error(
            `Scenario cleanup failed: ${message}`,
            bodyFailed ? { cause: bodyError } : undefined,
          );
        }
        if (bodyFailed) throw bodyError;
        }),
      {
        migrate: (url: string) => migrateReference(runProfile, url),
        ...(templateKey ? { templateKey } : {}),
        retainDatabase: false,
      },
    );
  } catch (error) {
    failed = true;
    runError = error;
  }

  let proxyError: unknown;
  try {
    await proxy.close();
  } catch (error) {
    proxyError = error;
  }
  recordPairingObservation(casePath, profile.id, pairing, !failed && !proxyError);
  if (proxyError) {
    const message =
      proxyError instanceof Error ? proxyError.message : String(proxyError);
    throw new Error(
      `Scenario cleanup failed: ${message}`,
      failed ? { cause: runError } : undefined,
    );
  }
  if (failed) throw runError;
}

export async function runPair(
  profile: Profile,
  run: (s: Pair) => Promise<void>,
  options?: { mode?: PairMode },
): Promise<void> {
  if (!isProfile(profile)) {
    throw new TypeError("runPair requires a complete Profile");
  }
  if (typeof run !== "function") {
    throw new TypeError("runPair requires a run function");
  }
  if (
    options?.mode !== undefined &&
    options.mode !== "control" &&
    options.mode !== "all"
  ) {
    throw new TypeError(`Unsupported pair mode: ${String(options.mode)}`);
  }
  let casePath: string | undefined;
  try {
    casePath = callingCasePath();
  } catch {
    casePath = undefined;
  }
  await runScenario(profile, run, {
    mode: options?.mode ?? pairMode(),
    ...(casePath ? { casePath } : {}),
  });
}

export function scenario(
  name: string,
  run: (s: Pair) => Promise<void>,
): void {
  if (typeof name !== "string" || name.length === 0) {
    throw new TypeError("scenario name must be a non-empty string");
  }
  if (typeof run !== "function") {
    throw new TypeError("scenario run must be a function");
  }
  const casePath = callingCasePath();
  const timeout =
    pairMode() === "all" ? ALL_MODE_SCENARIO_TIMEOUT_MS : SCENARIO_TIMEOUT_MS;
  it(name, async () => {
    const profile = await profileForCase(casePath);
    await runScenario(profile, run, { casePath });
  }, { timeout });
}
