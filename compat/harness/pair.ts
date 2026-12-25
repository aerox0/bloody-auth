import { existsSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";
import { chromium, type Browser } from "playwright";
import { Pool } from "pg";
import { it } from "vitest";
import { startBlood, type BloodHostMode } from "./blood.js";
import { withDatabase } from "./database.js";
import { migrateReference, startReference, type Peer } from "./peer.js";
import { withOrigin, type Profile } from "./profile.js";
import {
  startProxy,
  type ProxyRequest,
  type SideClient,
  type SideId,
  type TestProxy,
} from "./proxy.js";
import { resolveCompatSdkEntry } from "./reference.js";
import { attachPairRecorder, createPairRecorder } from "./trace.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PROFILES_ROOT = resolve(COMPAT_ROOT, "profiles");
const SCENARIO_TIMEOUT_MS = 120_000;
const ALL_MODE_SCENARIO_TIMEOUT_MS = 480_000;
const BASELINE_CASE_STEMS = new Set(["control", "transport", "trace"]);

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
};

let sdkBundlePromise: Promise<string> | null = null;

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

async function runScenario(
  profile: Profile,
  run: (s: Pair) => Promise<void>,
  mode: PairMode = pairMode(),
): Promise<void> {
  const pairings = pairingsForMode(mode);
  for (const pairing of pairings) {
    await runPairing(profile, pairing, run);
  }
}

async function runPairing(
  profile: Profile,
  pairing: Pairing,
  run: (s: Pair) => Promise<void>,
): Promise<void> {
  await withDatabase(async (url) => {
    const proxy: TestProxy = await startProxy({
      origin: "http://127.0.0.1:0",
      basePath: profile.basePath,
    });
    let db: Pool | null = null;
    let browser: Browser | null = null;
    const effectUnsubscribes: Array<() => void> = [];
    let failed = false;
    let runError: unknown;
    try {
      const runProfile = withOrigin(profile, proxy.url);
      await migrateReference(runProfile, url);
      const peerA = await startSide(
        pairing.a,
        pairing.bloodMode,
        runProfile,
        url,
      );
      const peerB = await startSide(
        pairing.b,
        pairing.bloodMode,
        runProfile,
        url,
      );
      proxy.setUpstreams({ a: peerA.url, b: peerB.url });

      db = new Pool({ connectionString: url, max: 4 });
      db.on("error", () => {});
      browser = await chromium.launch({
        headless: true,
        args: ["--no-sandbox"],
      });
      const context = await browser.newContext();
      const page = await context.newPage();
      const cdp = await context.newCDPSession(page);
      await cdp.send("Network.setCacheDisabled", { cacheDisabled: true });
      await page.route(`${runProfile.origin}/__bloody_harness__`, (route) =>
        route.fulfill({
          status: 200,
          contentType: "text/html",
          body: "<!doctype html><html><body></body></html>",
        }),
      );
      await page.goto(`${runProfile.origin}/__bloody_harness__`);
      await page.addScriptTag({ content: await loadSdkBundle() });

      const recorder = createPairRecorder({
        profile: runProfile,
        databaseUrl: url,
        db,
        page,
        origin: runProfile.origin,
      });
      await recorder.installSdkCapture();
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
        page,
        async route(side) {
          const id = sideIds.get(side);
          if (!id) {
            throw new Error("route requires one of the pair's sides");
          }
          proxy.route(id);
        },
        requests: proxy.requests,
      };
      attachPairRecorder(pair, recorder);
      await run(pair);
    } catch (error) {
      failed = true;
      runError = error;
    }

    const cleanupErrors: unknown[] = [];
    for (const unsubscribe of effectUnsubscribes.splice(0).reverse()) {
      try {
        unsubscribe();
      } catch (error) {
        cleanupErrors.push(error);
      }
    }
    if (browser) {
      try {
        await browser.close();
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
    try {
      await proxy.close();
    } catch (error) {
      cleanupErrors.push(error);
    }
    if (cleanupErrors.length > 0) {
      const message = cleanupErrors
        .map((error) => (error instanceof Error ? error.message : String(error)))
        .join("; ");
      throw new Error(
        `Scenario cleanup failed: ${message}`,
        failed ? { cause: runError } : undefined,
      );
    }
    if (failed) throw runError;
  });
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
  await runScenario(profile, run, options?.mode ?? pairMode());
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
  it(name, { timeout }, async () => {
    const profile = await profileForCase(casePath);
    await runScenario(profile, run);
  });
}
