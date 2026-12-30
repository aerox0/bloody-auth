import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { vectors } from "./vectors.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");
const SRC_ROOT = join(REPO_ROOT, "src");
const DATA_PATH = join(SRC_ROOT, "crypto/unicode_data.blood");
const LICENSE_PATH = join(SRC_ROOT, "crypto/UNICODE_LICENSE.txt");
const CACHE_ROOT = join(REPO_ROOT, ".blood/unicode");

export const UNICODE_VERSION = "17.0.0";
export const REFERENCE_UNICODE_VERSION = "17.0";
const UCD_BASE = `https://www.unicode.org/Public/${UNICODE_VERSION}/ucd/`;
const UCD_MIRROR_BASE = `https://unicode.org/Public/${UNICODE_VERSION}/ucd/`;
const LICENSE_URL = "https://www.unicode.org/license.txt";
const LICENSE_MIRROR_URL = "https://unicode.org/license.txt";

type SourceSpec = {
  name: string;
  url: string;
  mirrors: string[];
  sha256: string;
  bytes: number;
};

const SOURCES = {
  unicodeData: {
    name: "UnicodeData.txt",
    url: `${UCD_BASE}UnicodeData.txt`,
    mirrors: [`${UCD_MIRROR_BASE}UnicodeData.txt`],
    sha256: "2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c",
    bytes: 2198209,
  },
  derivedNormalizationProps: {
    name: "DerivedNormalizationProps.txt",
    url: `${UCD_BASE}DerivedNormalizationProps.txt`,
    mirrors: [`${UCD_MIRROR_BASE}DerivedNormalizationProps.txt`],
    sha256: "71fd6a206a2c0cdd41feb6b7f656aa31091db45e9cedc926985d718397f9e488",
    bytes: 1377582,
  },
  normalizationTest: {
    name: "NormalizationTest.txt",
    url: `${UCD_BASE}NormalizationTest.txt`,
    mirrors: [`${UCD_MIRROR_BASE}NormalizationTest.txt`],
    sha256: "5019ffd530751a741900c849c0e010332f142a3612234639bd200b82138a87db",
    bytes: 2827429,
  },
  readMe: {
    name: "ReadMe.txt",
    url: `${UCD_BASE}ReadMe.txt`,
    mirrors: [`${UCD_MIRROR_BASE}ReadMe.txt`],
    sha256: "9fe1a90bd32659d7953616283dc2bffaa165518aae9ace026040c42c559ba606",
    bytes: 740,
  },
  specialCasing: {
    name: "SpecialCasing.txt",
    url: `${UCD_BASE}SpecialCasing.txt`,
    mirrors: [`${UCD_MIRROR_BASE}SpecialCasing.txt`],
    sha256: "efc25faf19de21b92c1194c111c932e03d2a5eaf18194e33f1156e96de4c9588",
    bytes: 17049,
  },
  license: {
    name: "unicode-license.txt",
    url: LICENSE_URL,
    mirrors: [LICENSE_MIRROR_URL],
    sha256: "e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96",
    bytes: 1995,
  },
} as const satisfies Record<string, SourceSpec>;

type SourceName = keyof typeof SOURCES;

export type UnicodeSourceFile = SourceSpec & {
  path: string;
};

export type UnicodeSources = {
  directory: string;
  files: Record<SourceName, UnicodeSourceFile>;
};

export type UnicodeProvenance = {
  version: string;
  nodeUnicode: string;
  nodeIcu: string;
  sources: Array<{
    name: string;
    url: string;
    mirrors: string[];
    sha256: string;
    bytes: number;
  }>;
};

type RawDecomposition = {
  compat: boolean;
  cps: number[];
};

type ParsedUcd = {
  assigned: Set<number>;
  ccc: Map<number, number>;
  rawDecompositions: Map<number, RawDecomposition>;
  exclusions: Set<number>;
  simpleUpper: Map<number, number>;
  specialUpper: Map<number, number[]>;
};

type NormalizationCase = {
  part: string;
  columns: number[][];
};

const S_BASE = 0xac00;
const L_BASE = 0x1100;
const V_BASE = 0x1161;
const T_BASE = 0x11a7;
const T_COUNT = 28;
const N_COUNT = 588;
const S_COUNT = 11172;

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function unicodeProvenance(): UnicodeProvenance {
  return {
    version: UNICODE_VERSION,
    nodeUnicode: process.versions.unicode ?? "unknown",
    nodeIcu: process.versions.icu ?? "unknown",
    sources: Object.values(SOURCES).map((source) => ({
      name: source.name,
      url: source.url,
      mirrors: [...source.mirrors],
      sha256: source.sha256,
      bytes: source.bytes,
    })),
  };
}

async function fetchBytes(url: string): Promise<Buffer> {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  if (!response.ok) {
    throw new Error(`Unicode source fetch failed (${response.status}) for ${url}`);
  }
  return Buffer.from(await response.arrayBuffer());
}

async function ensureSource(
  cacheDirectory: string,
  spec: SourceSpec,
): Promise<UnicodeSourceFile> {
  const path = join(cacheDirectory, spec.name);
  try {
    const cached = await readFile(path);
    if (cached.byteLength !== spec.bytes || sha256(cached) !== spec.sha256) {
      throw new Error(
        `cached Unicode source ${spec.name} does not match the pinned version/digest`,
      );
    }
    return { ...spec, mirrors: [...spec.mirrors], path };
  } catch (error) {
    if (
      !(
        typeof error === "object" &&
        error !== null &&
        "code" in error &&
        error.code === "ENOENT"
      )
    ) {
      throw error;
    }
  }

  const failures: string[] = [];
  for (const url of [spec.url, ...spec.mirrors]) {
    let downloaded: Buffer;
    try {
      downloaded = await fetchBytes(url);
    } catch (error) {
      failures.push(
        `${url}: ${error instanceof Error ? error.message : String(error)}`,
      );
      continue;
    }
    const digest = sha256(downloaded);
    if (downloaded.byteLength !== spec.bytes || digest !== spec.sha256) {
      failures.push(
        `${url}: got ${downloaded.byteLength} bytes sha256=${digest}, expected ${spec.bytes} bytes sha256=${spec.sha256}`,
      );
      continue;
    }
    const temporary = `${path}.tmp-${process.pid}`;
    await writeFile(temporary, downloaded);
    await rename(temporary, path);
    return { ...spec, mirrors: [...spec.mirrors], path };
  }
  throw new Error(
    `could not fetch verified Unicode ${UNICODE_VERSION} source ${spec.name}: ${failures.join("; ")}`,
  );
}

function verifyVersionMarkers(texts: {
  readMe: string;
  derivedNormalizationProps: string;
  normalizationTest: string;
  license: string;
}): void {
  if (!texts.readMe.includes(`Version ${UNICODE_VERSION} of the Unicode Standard`)) {
    throw new Error(`Unicode ReadMe does not declare version ${UNICODE_VERSION}`);
  }
  if (
    !texts.derivedNormalizationProps.startsWith(
      `# DerivedNormalizationProps-${UNICODE_VERSION}.txt`,
    )
  ) {
    throw new Error(
      `DerivedNormalizationProps header does not declare version ${UNICODE_VERSION}`,
    );
  }
  if (
    !texts.normalizationTest.startsWith(
      `# NormalizationTest-${UNICODE_VERSION}.txt`,
    )
  ) {
    throw new Error(
      `NormalizationTest header does not declare version ${UNICODE_VERSION}`,
    );
  }
  if (
    !texts.license.includes("UNICODE LICENSE V3") ||
    !texts.license.includes("Copyright © 1991-2026 Unicode, Inc.")
  ) {
    throw new Error("Unicode license file is not the expected Unicode License V3");
  }
}

export async function ensureUnicodeSources(): Promise<UnicodeSources> {
  const directory = join(CACHE_ROOT, UNICODE_VERSION);
  await mkdir(directory, { recursive: true });
  const files = {} as Record<SourceName, UnicodeSourceFile>;
  for (const name of Object.keys(SOURCES) as SourceName[]) {
    files[name] = await ensureSource(directory, SOURCES[name]);
  }
  verifyVersionMarkers({
    readMe: await readFile(files.readMe.path, "utf8"),
    derivedNormalizationProps: await readFile(
      files.derivedNormalizationProps.path,
      "utf8",
    ),
    normalizationTest: await readFile(files.normalizationTest.path, "utf8"),
    license: await readFile(files.license.path, "utf8"),
  });
  return { directory, files };
}

function parseHexRange(text: string): number[] {
  const trimmed = text.trim();
  if (trimmed.includes("..")) {
    const [first, last] = trimmed.split("..");
    if (!first || !last) throw new Error(`malformed Unicode range ${text}`);
    const start = parseInt(first, 16);
    const end = parseInt(last, 16);
    if (!Number.isInteger(start) || !Number.isInteger(end) || end < start) {
      throw new Error(`malformed Unicode range ${text}`);
    }
    return [start, end];
  }
  const value = parseInt(trimmed, 16);
  if (!Number.isInteger(value)) throw new Error(`malformed code point ${text}`);
  return [value, value];
}

function parseUcd(
  unicodeDataText: string,
  derivedNormalizationPropsText: string,
  specialCasingText: string,
): ParsedUcd {
  const assigned = new Set<number>();
  const ccc = new Map<number, number>();
  const rawDecompositions = new Map<number, RawDecomposition>();
  const simpleUpper = new Map<number, number>();
  const specialUpper = new Map<number, number[]>();
  let rangeStart: number | null = null;
  let rangeCcc: number | null = null;

  for (const rawLine of unicodeDataText.split("\n")) {
    const line = rawLine.trimEnd();
    if (line.length === 0) continue;
    const fields = line.split(";");
    if (fields.length < 6) throw new Error("malformed UnicodeData line");
    const cp = parseInt(fields[0] ?? "", 16);
    const name = fields[1] ?? "";
    const cccValue = parseInt(fields[3] ?? "", 10);
    const decomposition = fields[5] ?? "";
    const uppercaseField = fields[12] ?? "";
    if (!Number.isInteger(cp)) throw new Error("malformed UnicodeData code point");
    if (name.endsWith(", First>")) {
      if (rangeStart !== null) throw new Error("nested UnicodeData range");
      if (decomposition !== "") {
        throw new Error(`range ${name} unexpectedly has a decomposition`);
      }
      rangeStart = cp;
      rangeCcc = cccValue;
      continue;
    }
    if (name.endsWith(", Last>")) {
      if (rangeStart === null) throw new Error("UnicodeData range without First");
      if (decomposition !== "") {
        throw new Error(`range ${name} unexpectedly has a decomposition`);
      }
      if (rangeCcc !== null && rangeCcc !== 0) {
        for (let x = rangeStart; x <= cp; x += 1) ccc.set(x, rangeCcc);
      }
      for (let x = rangeStart; x <= cp; x += 1) assigned.add(x);
      rangeStart = null;
      rangeCcc = null;
      continue;
    }
    if (rangeStart !== null) throw new Error("UnicodeData range missing Last");
    assigned.add(cp);
    if (uppercaseField.length > 0) {
      const mapped = parseInt(uppercaseField, 16);
      if (!Number.isInteger(mapped) || mapped < 0 || mapped > 0x10ffff) {
        throw new Error(`malformed uppercase mapping for U+${fields[0]}`);
      }
      if (mapped !== cp) simpleUpper.set(cp, mapped);
    }
    if (!Number.isInteger(cccValue)) {
      throw new Error(`malformed combining class for U+${fields[0]}`);
    }
    if (cccValue !== 0) ccc.set(cp, cccValue);
    if (decomposition !== "") {
      let rest = decomposition;
      let compat = false;
      if (rest.startsWith("<")) {
        compat = true;
        const end = rest.indexOf(">");
        if (end < 0) throw new Error(`malformed decomposition tag for U+${fields[0]}`);
        rest = rest.slice(end + 1).trim();
      }
      const cps = rest
        .split(/\s+/)
        .filter((token) => token.length > 0)
        .map((token) => parseInt(token, 16));
      if (
        cps.length === 0 ||
        cps.some((value) => !Number.isInteger(value) || value < 0 || value > 0x10ffff)
      ) {
        throw new Error(`malformed decomposition for U+${fields[0]}`);
      }
      rawDecompositions.set(cp, { compat, cps });
    }
  }
  if (rangeStart !== null) throw new Error("UnicodeData range missing Last");

  const exclusions = new Set<number>();
  for (const rawLine of derivedNormalizationPropsText.split("\n")) {
    const code = (rawLine.split("#")[0] ?? "").trim();
    if (code.length === 0) continue;
    const fields = code.split(";").map((field) => field.trim());
    if (fields.length < 2 || fields[1] !== "Full_Composition_Exclusion") continue;
    const [start, end] = parseHexRange(fields[0] ?? "");
    if (start === undefined || end === undefined) {
      throw new Error("malformed Full_Composition_Exclusion range");
    }
    for (let x = start; x <= end; x += 1) exclusions.add(x);
  }
  if (exclusions.size === 0) {
    throw new Error("no Full_Composition_Exclusion entries parsed");
  }

  for (const rawLine of specialCasingText.split("\n")) {
    const code = (rawLine.split("#")[0] ?? "").trim();
    if (code.length === 0) continue;
    const fields = code.split(";").map((field) => field.trim());
    if (fields.length < 5) {
      throw new Error("malformed SpecialCasing line");
    }
    const condition = fields[4] ?? "";
    if (condition.length > 0) continue;
    const cp = parseInt(fields[0] ?? "", 16);
    if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff) {
      throw new Error("malformed SpecialCasing code point");
    }
    const upper = (fields[3] ?? "")
      .split(/\s+/)
      .filter((token) => token.length > 0)
      .map((token) => parseInt(token, 16));
    if (
      upper.length === 0 ||
      upper.some((value) => !Number.isInteger(value) || value < 0 || value > 0x10ffff)
    ) {
      throw new Error("malformed SpecialCasing uppercase mapping");
    }
    specialUpper.set(cp, upper);
  }

  return {
    assigned,
    ccc,
    rawDecompositions,
    exclusions,
    simpleUpper,
    specialUpper,
  };
}

function decomposeCodePoint(
  cp: number,
  out: number[],
  rawDecompositions: Map<number, RawDecomposition>,
): void {
  if (cp >= S_BASE && cp < S_BASE + S_COUNT) {
    const sIndex = cp - S_BASE;
    const l = L_BASE + Math.floor(sIndex / N_COUNT);
    const v = V_BASE + Math.floor((sIndex % N_COUNT) / T_COUNT);
    const t = sIndex % T_COUNT;
    out.push(l, v);
    if (t !== 0) out.push(T_BASE + t);
    return;
  }
  const raw = rawDecompositions.get(cp);
  if (raw) {
    for (const target of raw.cps) {
      decomposeCodePoint(target, out, rawDecompositions);
    }
    return;
  }
  out.push(cp);
}

type Tables = {
  decompEntries: Array<[number, number[]]>;
  composeEntries: Array<[number, number, number]>;
  cccEntries: Array<[number, number]>;
  upperEntries: Array<[number, number[]]>;
  decompKeys: string;
  decompOffsets: string;
  decompValues: string;
  composeKeys: string;
  composeValues: string;
  cccKeys: string;
  cccValues: string;
  upperKeys: string;
  upperOffsets: string;
  upperValues: string;
};

function buildTables(parsed: ParsedUcd): Tables {
  const decompEntries: Array<[number, number[]]> = [...parsed.rawDecompositions.keys()]
    .sort((a, b) => a - b)
    .map((cp) => {
      const out: number[] = [];
      decomposeCodePoint(cp, out, parsed.rawDecompositions);
      return [cp, out];
    });

  const pairMap = new Map<string, number>();
  for (const [cp, raw] of parsed.rawDecompositions) {
    if (raw.compat || raw.cps.length !== 2 || parsed.exclusions.has(cp)) continue;
    const [a, b] = raw.cps;
    if (a === undefined || b === undefined) continue;
    const key = `${a},${b}`;
    if (pairMap.has(key)) throw new Error(`duplicate composition pair for U+${cp.toString(16)}`);
    pairMap.set(key, cp);
  }
  const composeEntries: Array<[number, number, number]> = [...pairMap.entries()]
    .map(([key, composite]) => {
      const [aText, bText] = key.split(",");
      const a = Number(aText);
      const b = Number(bText);
      if (!Number.isInteger(a) || !Number.isInteger(b)) {
        throw new Error("malformed composition pair");
      }
      return [a, b, composite] as [number, number, number];
    })
    .sort((left, right) => left[0] - right[0] || left[1] - right[1]);

  const upperEntries: Array<[number, number[]]> = [];
  const upperCandidates = new Set<number>([
    ...parsed.simpleUpper.keys(),
    ...parsed.specialUpper.keys(),
  ]);
  for (const cp of [...upperCandidates].sort((a, b) => a - b)) {
    const special = parsed.specialUpper.get(cp);
    if (special !== undefined) {
      if (!(special.length === 1 && special[0] === cp)) {
        upperEntries.push([cp, special]);
      }
      continue;
    }
    const simple = parsed.simpleUpper.get(cp);
    if (simple !== undefined && simple !== cp) {
      upperEntries.push([cp, [simple]]);
    }
  }
  const cccEntries: Array<[number, number]> = [...parsed.ccc.entries()].sort(
    (left, right) => left[0] - right[0],
  );
  const maxCcc = cccEntries.reduce((max, [, value]) => Math.max(max, value), 0);
  if (maxCcc > 0xff) throw new Error("combining class exceeds one byte");

  const decompKeys = decompEntries.map(([cp]) => hex(cp, 6)).join("");
  const decompOffsetsParts: string[] = [];
  const decompValuesParts: string[] = [];
  let cumulative = 0;
  for (const [, targets] of decompEntries) {
    cumulative += targets.length;
    decompOffsetsParts.push(hex(cumulative, 5));
    for (const target of targets) decompValuesParts.push(hex(target, 6));
  }
  const composeKeys = composeEntries
    .map(([a, b]) => `${hex(a, 6)}${hex(b, 6)}`)
    .join("");
  const composeValues = composeEntries
    .map(([, , composite]) => hex(composite, 6))
    .join("");
  const cccKeys = cccEntries.map(([cp]) => hex(cp, 6)).join("");
  const cccValues = cccEntries.map(([, value]) => hex(value, 2)).join("");
  const upperKeys = upperEntries.map(([cp]) => hex(cp, 6)).join("");
  const upperOffsetsParts: string[] = [];
  const upperValuesParts: string[] = [];
  let upperCumulative = 0;
  for (const [, targets] of upperEntries) {
    upperCumulative += targets.length;
    upperOffsetsParts.push(hex(upperCumulative, 5));
    for (const target of targets) upperValuesParts.push(hex(target, 6));
  }

  return {
    decompEntries,
    composeEntries,
    cccEntries,
    upperEntries,
    decompKeys,
    decompOffsets: decompOffsetsParts.join(""),
    decompValues: decompValuesParts.join(""),
    composeKeys,
    composeValues,
    cccKeys,
    cccValues,
    upperKeys,
    upperOffsets: upperOffsetsParts.join(""),
    upperValues: upperValuesParts.join(""),
  };
}

function hex(value: number, width: number): string {
  if (!Number.isInteger(value) || value < 0 || value >= 16 ** width) {
    throw new Error(`value ${value} does not fit in ${width} hex digits`);
  }
  return value.toString(16).toUpperCase().padStart(width, "0");
}

function renderDataFile(tables: Tables): string {
  const provenance = Object.values(SOURCES)
    .map(
      (source) =>
        `//   ${source.url}\n//     sha256 ${source.sha256} (${source.bytes} bytes)`,
    )
    .join("\n");
  const lines = [
    "// Generated from the Unicode Character Database by compat/harness/unicode.ts.",
    `// Unicode Character Database version: ${UNICODE_VERSION}`,
    `// Reference runtime: Node Unicode ${REFERENCE_UNICODE_VERSION} (ICU 78.3).`,
    "// Sources:",
    provenance,
    "// License: Unicode License V3; see src/crypto/UNICODE_LICENSE.txt.",
    "// Regenerate with: pnpm --dir compat exec tsx harness/unicode.ts generate",
    "namespace bloody_auth",
    "",
    `pub const UNICODE_VERSION: str = "${UNICODE_VERSION}"`,
    `pub const DECOMP_COUNT: u64 = ${tables.decompEntries.length}u64`,
    `pub const COMPOSE_COUNT: u64 = ${tables.composeEntries.length}u64`,
    `pub const CCC_COUNT: u64 = ${tables.cccEntries.length}u64`,
    `pub const UPPER_COUNT: u64 = ${tables.upperEntries.length}u64`,
    "",
    `pub const DECOMP_KEYS: str = "${tables.decompKeys}"`,
    `pub const DECOMP_OFFSETS: str = "${tables.decompOffsets}"`,
    `pub const DECOMP_VALUES: str = "${tables.decompValues}"`,
    `pub const COMPOSE_KEYS: str = "${tables.composeKeys}"`,
    `pub const COMPOSE_VALUES: str = "${tables.composeValues}"`,
    `pub const CCC_KEYS: str = "${tables.cccKeys}"`,
    `pub const CCC_VALUES: str = "${tables.cccValues}"`,
    `pub const UPPER_KEYS: str = "${tables.upperKeys}"`,
    `pub const UPPER_OFFSETS: str = "${tables.upperOffsets}"`,
    `pub const UPPER_VALUES: str = "${tables.upperValues}"`,
    "",
  ];
  return lines.join("\n");
}

export async function generateUnicodeData(): Promise<{
  dataPath: string;
  licensePath: string;
  counts: { decomp: number; compose: number; ccc: number; upper: number };
}> {
  const sources = await ensureUnicodeSources();
  const parsed = parseUcd(
    await readFile(sources.files.unicodeData.path, "utf8"),
    await readFile(sources.files.derivedNormalizationProps.path, "utf8"),
    await readFile(sources.files.specialCasing.path, "utf8"),
  );
  const tables = buildTables(parsed);
  const rendered = renderDataFile(tables);
  await writeFile(DATA_PATH, rendered, "utf8");
  const licenseBytes = await readFile(sources.files.license.path);
  await writeFile(LICENSE_PATH, licenseBytes);
  return {
    dataPath: DATA_PATH,
    licensePath: LICENSE_PATH,
    counts: {
      decomp: tables.decompEntries.length,
      compose: tables.composeEntries.length,
      ccc: tables.cccEntries.length,
      upper: tables.upperEntries.length,
    },
  };
}

function parseNormalizationTest(text: string): {
  cases: NormalizationCase[];
  part1Singles: Set<number>;
} {
  const cases: NormalizationCase[] = [];
  const part1Singles = new Set<number>();
  let part = "";
  for (const rawLine of text.split("\n")) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("@Part")) {
      part = trimmed.split(/\s+/)[0] ?? "";
      continue;
    }
    const code = (trimmed.split("#")[0] ?? "").trim();
    if (code.length === 0) continue;
    const rawColumns = code.split(";");
    while (
      rawColumns.length > 0 &&
      (rawColumns[rawColumns.length - 1] ?? "").trim() === ""
    ) {
      rawColumns.pop();
    }
    if (rawColumns.length !== 5) {
      throw new Error(`malformed NormalizationTest line: ${code.slice(0, 80)}`);
    }
    const columns = rawColumns.map((column) => {
      const value = column.trim();
      if (value.length === 0) return [];
      return value.split(/\s+/).map((token) => parseInt(token, 16));
    });
    const first = columns[0] ?? [];
    if (part === "@Part1" && first.length === 1 && first[0] !== undefined) {
      part1Singles.add(first[0]);
    }
    cases.push({ part, columns });
  }
  return { cases, part1Singles };
}

function hexSequence(cps: number[]): string {
  return cps.length === 0 ? "-" : cps.map((cp) => cp.toString(16).toUpperCase()).join(" ");
}

function parseSequenceOutput(text: string): number[] {
  const trimmed = text.trim();
  if (trimmed.length === 0 || trimmed === "-") return [];
  return trimmed.split(/\s+/).map((token) => parseInt(token, 16));
}

function stringToCodepoints(text: string): number[] {
  return Array.from(text, (ch) => ch.codePointAt(0) ?? 0);
}

const RUNNER_SOURCE = `namespace unicode_conformance

@derive(std.Show)
priv struct RunnerFailure {
    msg: str,
}

priv fn parse_hex_digits(s: str, start: u64, end: u64) -> u32 fails { RunnerFailure } {
    let value: u32 = 0u32
    let i: u64 = start
    while i < end {
        let b: u32 = s.byte(i).to_u32()
        let digit: u32 = if b >= 48u32 && b <= 57u32 {
            b - 48u32
        } else if b >= 65u32 && b <= 70u32 {
            b - 55u32
        } else if b >= 97u32 && b <= 102u32 {
            b - 87u32
        } else {
            fail RunnerFailure { msg: "invalid hex digit" }
        }
        value = value * 16u32 + digit
        i += 1u64
    }
    value
}

priv fn parse_sequence(line: str) -> str fails { RunnerFailure } {
    if line == "-" || line.is_empty() {
        return ""
    }
    let out: str = std.text.with_capacity(line.len())
    let i: u64 = 0u64
    while i < line.len() {
        while i < line.len() && line.byte(i) == 32u8 {
            i += 1u64
        }
        if i >= line.len() {
            break
        }
        let start: u64 = i
        while i < line.len() && line.byte(i) != 32u8 {
            i += 1u64
        }
        let cp: u32 = parse_hex_digits(line, start, i)?
        out.push_scalar(cp)
    }
    out
}

priv fn format_sequence(s: str) -> str {
    if s.is_empty() {
        return "-"
    }
    let out: str = std.text.with_capacity(s.len() * 6u64)
    let first: bool = true
    for cp: u32 in s.chars() {
        if !first {
            out.push(" ")
        }
        out.push_hex_u64(cp.to_u64(), 4u64)
        first = false
    }
    out
}

pub fn main() -> u8 needs { std.sys.Host } {
    provide { std.sys.SystemStdio } {
        let input: std.bytes.Bytes = std.bytes.Bytes.new()
        loop {
            let n: u64 = try {
                std.sys.Stdio.read_in(mut input)?
            } catch {
                _ => return 1u8,
            }
            if n == 0u64 {
                break
            }
        }
        let text: str = try {
            input.to_str()?
        } catch {
            _ => return 1u8,
        }
        let lines: Vec<str> = text.lines()
        let output: str = std.text.with_capacity(text.len() * 2u64)
        for line in lines {
            let seq: str = try {
                parse_sequence(line)?
            } catch {
                _ => return 1u8,
            }
            let normalized: str = try {
                bloody_auth.nfkc(seq)?
            } catch {
                _ => return 1u8,
            }
            output.push(format_sequence(normalized))
            output.push("\\n")
        }
        try {
            std.sys.Stdio.write_out(std.bytes.of_str(output).view_of())?
        } catch {
            _ => return 1u8,
        }
    }
    0u8
}
`;

async function copyTree(source: string, destination: string): Promise<void> {
  await mkdir(destination, { recursive: true });
  for (const entry of await readdir(source, { withFileTypes: true })) {
    const from = join(source, entry.name);
    const to = join(destination, entry.name);
    if (entry.isDirectory()) {
      await copyTree(from, to);
    } else if (entry.isFile()) {
      await copyFile(from, to);
    }
  }
}

function runChecked(
  command: string,
  args: string[],
  options: { cwd: string; input?: string; maxBuffer: number; timeout: number },
): string {
  const run = spawnSync(command, args, {
    cwd: options.cwd,
    encoding: "utf8",
    input: options.input,
    timeout: options.timeout,
    maxBuffer: options.maxBuffer,
    env: {
      ...process.env,
      BLOOD_NO_VERDICT_CACHE: process.env.BLOOD_NO_VERDICT_CACHE ?? "1",
    },
  });
  if (run.error) {
    throw new Error(`${command} could not run: ${run.error.message}`);
  }
  if (run.status !== 0) {
    throw new Error(
      `${command} ${args.join(" ")} failed (status ${String(run.status)}): ${`${run.stdout ?? ""}\n${run.stderr ?? ""}`.trim().slice(-2048)}`,
    );
  }
  if (run.stderr !== "") {
    throw new Error(`${command} wrote stderr: ${run.stderr.trim().slice(-2048)}`);
  }
  return run.stdout;
}

async function buildConformanceRunner(): Promise<{ binary: string; cleanup: () => Promise<void> }> {
  await mkdir("/tmp/opencode", { recursive: true });
  const root = await mkdtemp(join("/tmp/opencode", "unicode-conformance-"));
  const cleanup = async () => {
    await rm(root, { recursive: true, force: true });
  };
  try {
    await copyFile(join(REPO_ROOT, "package.blood"), join(root, "package.blood"));
    await copyTree(SRC_ROOT, join(root, "src"));
    await mkdir(join(root, "runner"), { recursive: true });
    await writeFile(
      join(root, "workspace.blood"),
      'Workspace { members: [".", "runner"] }\n',
      "utf8",
    );
    await writeFile(
      join(root, "runner/package.blood"),
      [
        "Package {",
        '    name: "unicode_conformance"',
        '    entry: "unicode_conformance.main"',
        "    deps: [",
        '        Dep { name: "bloody_auth" }',
        "    ]",
        "}",
        "",
      ].join("\n"),
      "utf8",
    );
    await writeFile(join(root, "runner/main.blood"), RUNNER_SOURCE, "utf8");
    const binary = join(root, "conformance");
    runChecked("blood", ["build", "unicode_conformance.main", "-o", binary], {
      cwd: root,
      maxBuffer: 16 * 1024 * 1024,
      timeout: 120_000,
    });
    return { binary, cleanup };
  } catch (error) {
    await cleanup();
    throw error;
  }
}

function runNativeLines(binary: string, lines: string[]): number[][] {
  const input = lines.length === 0 ? "" : `${lines.join("\n")}\n`;
  const stdout = runChecked(binary, [], {
    cwd: dirname(binary),
    input,
    maxBuffer: 256 * 1024 * 1024,
    timeout: 120_000,
  });
  const rawLines = stdout.split("\n");
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") rawLines.pop();
  if (rawLines.length !== lines.length) {
    throw new Error(
      `native Unicode runner returned ${rawLines.length} lines for ${lines.length} inputs`,
    );
  }
  return rawLines.map(parseSequenceOutput);
}

function sameSequence(left: number[], right: number[]): boolean {
  return (
    left.length === right.length && left.every((value, index) => value === right[index])
  );
}

function formatCodepoints(cps: number[]): string {
  return cps.length === 0
    ? "<empty>"
    : cps.map((cp) => `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`).join(" ");
}

export type UnicodeConformanceSummary = {
  unicodeVersion: string;
  nodeVersion: string;
  nodeUnicode: string;
  nodeIcu: string;
  sources: UnicodeProvenance["sources"];
  tables: { decomp: number; compose: number; ccc: number; upper: number };
  corpus: {
    lines: number;
    checks: number;
    nativeFailures: number;
    nodeFailures: number;
    crossRuntimeMismatches: number;
  };
  identity: {
    codepoints: number;
    nativeFailures: number;
    nodeFailures: number;
    crossRuntimeMismatches: number;
  };
  plan01Vectors: {
    vectors: number;
    inputs: number;
    failures: number;
    crossRuntimeMismatches: number;
  };
  combining: {
    inputs: number;
    failures: number;
    equal: boolean;
  };
};

export async function verifyUnicodeConformance(): Promise<UnicodeConformanceSummary> {
  if (process.versions.unicode !== REFERENCE_UNICODE_VERSION) {
    throw new Error(
      `reference Node Unicode drift: expected ${REFERENCE_UNICODE_VERSION}, got ${process.versions.unicode ?? "unknown"}`,
    );
  }
  if ("Ａbc12345".normalize("NFKC") !== "Abc12345") {
    throw new Error("reference Node NFKC does not match the pinned 01 example");
  }
  const sources = await ensureUnicodeSources();
  const unicodeDataText = await readFile(sources.files.unicodeData.path, "utf8");
  const derivedText = await readFile(
    sources.files.derivedNormalizationProps.path,
    "utf8",
  );
  const normalizationTestText = await readFile(
    sources.files.normalizationTest.path,
    "utf8",
  );
  const parsed = parseUcd(
    unicodeDataText,
    derivedText,
    await readFile(sources.files.specialCasing.path, "utf8"),
  );
  const tables = buildTables(parsed);
  const expectedData = renderDataFile(tables);
  const actualData = await readFile(DATA_PATH, "utf8");
  if (actualData !== expectedData) {
    throw new Error(
      "src/crypto/unicode_data.blood does not match the pinned Unicode 17.0.0 UCD tables",
    );
  }
  const license = await readFile(sources.files.license.path);
  const trackedLicense = await readFile(LICENSE_PATH);
  if (sha256(license) !== sha256(trackedLicense)) {
    throw new Error("src/crypto/UNICODE_LICENSE.txt does not match the Unicode license");
  }

  const { cases, part1Singles } = parseNormalizationTest(normalizationTestText);
  const corpusInputs: string[] = [];
  const corpusExpected: number[][] = [];
  for (const testCase of cases) {
    const expected = testCase.columns[3];
    if (!expected) throw new Error("NormalizationTest line lacks NFKC column");
    for (const column of testCase.columns) {
      corpusInputs.push(hexSequence(column));
      corpusExpected.push(expected);
    }
  }

  const identityCodepoints: number[] = [];
  for (const cp of [...parsed.assigned].sort((a, b) => a - b)) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    if (part1Singles.has(cp)) continue;
    identityCodepoints.push(cp);
  }
  const identityInputs = identityCodepoints.map((cp) => hexSequence([cp]));

  const passwordVectors = (await vectors()).filter(
    (vector) => vector.family === "password",
  );
  const planInputs: Array<{ label: string; input: number[]; expected: number[] }> = [];
  for (const vector of passwordVectors) {
    const password = vector.parameters.password;
    const normalized = vector.parameters.normalizedPassword;
    if (typeof password !== "string" || typeof normalized !== "string") {
      throw new Error(`password vector ${vector.name} lacks normalization fields`);
    }
    planInputs.push({
      label: vector.name,
      input: stringToCodepoints(password),
      expected: stringToCodepoints(normalized),
    });
  }
  const combiningInput = [0x65, 0x301];
  const combiningComposed = [0xe9];
  planInputs.push({
    label: "combining.e+U+0301",
    input: combiningInput,
    expected: combiningComposed,
  });
  planInputs.push({
    label: "combining.U+00E9",
    input: combiningComposed,
    expected: combiningComposed,
  });

  const runner = await buildConformanceRunner();
  let corpusOutputs: number[][];
  let identityOutputs: number[][];
  let planOutputs: number[][];
  try {
    corpusOutputs = runNativeLines(runner.binary, corpusInputs);
    identityOutputs = runNativeLines(runner.binary, identityInputs);
    planOutputs = runNativeLines(
      runner.binary,
      planInputs.map((item) => hexSequence(item.input)),
    );
  } finally {
    await runner.cleanup();
  }

  let corpusNativeFailures = 0;
  let corpusNodeFailures = 0;
  let corpusMismatches = 0;
  let firstCorpusFailure: string | null = null;
  for (let index = 0; index < corpusExpected.length; index += 1) {
    const expected = corpusExpected[index] ?? [];
    const native = corpusOutputs[index] ?? [];
    const inputText = corpusInputs[index] ?? "";
    const nodeInput = parseSequenceOutput(inputText);
    const nodeNormalized = stringToCodepoints(
      String.fromCodePoint(...nodeInput).normalize("NFKC"),
    );
    if (!sameSequence(nodeNormalized, expected)) corpusNodeFailures += 1;
    if (!sameSequence(native, expected)) {
      corpusNativeFailures += 1;
      if (firstCorpusFailure === null) {
        firstCorpusFailure = `input ${inputText} expected ${formatCodepoints(expected)} got ${formatCodepoints(native)}`;
      }
    }
    if (!sameSequence(native, nodeNormalized)) corpusMismatches += 1;
  }
  if (corpusNativeFailures > 0) {
    throw new Error(
      `native NFKC failed ${corpusNativeFailures}/${corpusExpected.length} conformance checks; first: ${firstCorpusFailure ?? "unknown"}`,
    );
  }

  let identityNativeFailures = 0;
  let identityNodeFailures = 0;
  let identityMismatches = 0;
  let firstIdentityFailure: string | null = null;
  for (let index = 0; index < identityCodepoints.length; index += 1) {
    const cp = identityCodepoints[index] ?? 0;
    const expected = [cp];
    const native = identityOutputs[index] ?? [];
    const nodeNormalized = stringToCodepoints(
      String.fromCodePoint(cp).normalize("NFKC"),
    );
    if (!sameSequence(nodeNormalized, expected)) identityNodeFailures += 1;
    if (!sameSequence(native, expected)) {
      identityNativeFailures += 1;
      if (firstIdentityFailure === null) {
        firstIdentityFailure = `U+${cp.toString(16).toUpperCase()} got ${formatCodepoints(native)}`;
      }
    }
    if (!sameSequence(native, nodeNormalized)) identityMismatches += 1;
  }
  if (identityNativeFailures > 0) {
    throw new Error(
      `native NFKC failed ${identityNativeFailures}/${identityCodepoints.length} identity checks; first: ${firstIdentityFailure ?? "unknown"}`,
    );
  }

  let planFailures = 0;
  let planMismatches = 0;
  let firstPlanFailure: string | null = null;
  for (let index = 0; index < planInputs.length; index += 1) {
    const item = planInputs[index];
    if (!item) continue;
    const native = planOutputs[index] ?? [];
    const nodeNormalized = stringToCodepoints(
      String.fromCodePoint(...item.input).normalize("NFKC"),
    );
    if (!sameSequence(native, item.expected) || !sameSequence(nodeNormalized, item.expected)) {
      planFailures += 1;
      if (firstPlanFailure === null) {
        firstPlanFailure = `${item.label}: expected ${formatCodepoints(item.expected)} got ${formatCodepoints(native)}`;
      }
    }
    if (!sameSequence(native, nodeNormalized)) planMismatches += 1;
  }
  if (planFailures > 0) {
    throw new Error(
      `native NFKC failed ${planFailures}/${planInputs.length} Plan 01/combining examples; first: ${firstPlanFailure ?? "unknown"}`,
    );
  }
  const combiningOutputs = planOutputs.slice(-2);
  const combiningEqual =
    combiningOutputs.length === 2 &&
    sameSequence(combiningOutputs[0] ?? [], combiningOutputs[1] ?? []) &&
    sameSequence(combiningOutputs[0] ?? [], combiningComposed);

  return {
    unicodeVersion: UNICODE_VERSION,
    nodeVersion: process.version,
    nodeUnicode: process.versions.unicode ?? "unknown",
    nodeIcu: process.versions.icu ?? "unknown",
    sources: unicodeProvenance().sources,
    tables: {
      decomp: tables.decompEntries.length,
      compose: tables.composeEntries.length,
      ccc: tables.cccEntries.length,
      upper: tables.upperEntries.length,
    },
    corpus: {
      lines: cases.length,
      checks: corpusExpected.length,
      nativeFailures: corpusNativeFailures,
      nodeFailures: corpusNodeFailures,
      crossRuntimeMismatches: corpusMismatches,
    },
    identity: {
      codepoints: identityCodepoints.length,
      nativeFailures: identityNativeFailures,
      nodeFailures: identityNodeFailures,
      crossRuntimeMismatches: identityMismatches,
    },
    plan01Vectors: {
      vectors: passwordVectors.length,
      inputs: planInputs.length,
      failures: planFailures,
      crossRuntimeMismatches: planMismatches,
    },
    combining: {
      inputs: 2,
      failures: combiningEqual ? 0 : 1,
      equal: combiningEqual,
    },
  };
}

const invokedPath = process.argv[1] ? resolve(process.argv[1]) : "";

if (invokedPath === fileURLToPath(import.meta.url)) {
  const command = process.argv[2] ?? "verify";
  const run = async () => {
    if (command === "generate") {
      const result = await generateUnicodeData();
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      return;
    }
    if (command === "sources") {
      const result = await ensureUnicodeSources();
      process.stdout.write(
        `${JSON.stringify(
          {
            provenance: unicodeProvenance(),
            files: Object.values(result.files).map((file) => ({
              name: file.name,
              path: file.path,
              sha256: file.sha256,
              bytes: file.bytes,
            })),
          },
          null,
          2,
        )}\n`,
      );
      return;
    }
    if (command === "verify") {
      const summary = await verifyUnicodeConformance();
      process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
      return;
    }
    throw new Error(`unknown unicode harness command: ${command}`);
  };
  void run().catch((error: unknown) => {
    process.stderr.write(
      `${error instanceof Error ? error.message : String(error)}\n`,
    );
    process.exitCode = 1;
  });
}
