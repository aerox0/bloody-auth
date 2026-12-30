import { readdir, readFile, realpath, stat } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { pin, validatePin } from "./reference.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export type InventoryStatus = "uncovered" | "covered" | "withheld";

export type InventoryRow = {
  feature: string;
  operation: string;
  visibility: string;
  method: string;
  path: string;
  mode: string;
  source: string;
  line: number;
  activation: string;
  schema: Record<string, string>;
  publicErrors: string[];
  status: InventoryStatus;
};

export type Inventory = {
  version: string;
  commit: string;
  paths: string[];
  http: string[];
  social: string[];
  presets: string[];
  rows: InventoryRow[];
};

const COMPANION_PACKAGES = [
  "api-key",
  "cimd",
  "electron",
  "expo",
  "i18n",
  "mcp",
  "oauth-provider",
  "passkey",
  "scim",
  "sso",
  "stripe",
] as const;

const REQUIRED_SECURITY_TESTS: ReadonlyArray<{
  path: string;
  checkpoint: string;
}> = [
  {
    path: "packages/better-auth/src/api/middlewares/origin-check.test.ts",
    checkpoint: "better-auth/src/api/routes security",
  },
  {
    path: "packages/better-auth/src/api/rate-limiter/rate-limiter.test.ts",
    checkpoint: "better-auth/src/api/routes rate limits",
  },
  {
    path: "packages/better-auth/src/api/server-only-endpoints.test.ts",
    checkpoint: "better-auth/src/api/index server-only operations",
  },
  {
    path: "packages/better-auth/src/api/routes/account.test.ts",
    checkpoint: "better-auth/src/api/routes accounts",
  },
  {
    path: "packages/better-auth/src/api/routes/cookie-cache-fallback.test.ts",
    checkpoint: "better-auth/src/cookies cache authority",
  },
  {
    path: "packages/better-auth/src/api/routes/email-verification.test.ts",
    checkpoint: "better-auth/src/api/routes email verification",
  },
  {
    path: "packages/better-auth/src/api/routes/password.test.ts",
    checkpoint: "better-auth/src/api/routes password recovery",
  },
  {
    path: "packages/better-auth/src/api/routes/session-api.test.ts",
    checkpoint: "better-auth/src/api/routes session authority",
  },
  {
    path: "packages/better-auth/src/api/routes/sign-in.test.ts",
    checkpoint: "better-auth/src/api/routes sign-in",
  },
  {
    path: "packages/better-auth/src/api/routes/sign-out.test.ts",
    checkpoint: "better-auth/src/api/routes sign-out",
  },
  {
    path: "packages/better-auth/src/api/routes/sign-up.test.ts",
    checkpoint: "better-auth/src/api/routes sign-up",
  },
  {
    path: "packages/better-auth/src/api/routes/update-user.test.ts",
    checkpoint: "better-auth/src/api/routes account lifecycle",
  },
  {
    path: "packages/better-auth/src/auth/trusted-origins.test.ts",
    checkpoint: "better-auth/src/api/routes trusted origins",
  },
  {
    path: "packages/better-auth/src/client/session-refresh.test.ts",
    checkpoint: "better-auth/src/client session refresh",
  },
  {
    path: "packages/better-auth/src/cookies/cookies.test.ts",
    checkpoint: "better-auth/src/cookies",
  },
  {
    path: "packages/better-auth/src/crypto/password.test.ts",
    checkpoint: "better-auth/src/crypto password hashing",
  },
  {
    path: "packages/better-auth/src/crypto/purpose.test.ts",
    checkpoint: "better-auth/src/crypto purpose keys",
  },
  {
    path: "packages/better-auth/src/crypto/secret-rotation.test.ts",
    checkpoint: "better-auth/src/crypto secret rotation",
  },
  {
    path: "packages/better-auth/src/oauth2/account-key.test.ts",
    checkpoint: "better-auth/src/oauth2 account keys",
  },
  {
    path: "packages/better-auth/src/oauth2/link-account.test.ts",
    checkpoint: "better-auth/src/oauth2 account linking",
  },
  {
    path: "packages/better-auth/src/oauth2/state.test.ts",
    checkpoint: "better-auth/src/oauth2 state",
  },
  {
    path: "packages/better-auth/src/oauth2/utils.test.ts",
    checkpoint: "better-auth/src/oauth2 utils",
  },
  {
    path: "packages/better-auth/src/plugins/two-factor/two-factor.security.test.ts",
    checkpoint: "better-auth/src/plugins two-factor security",
  },
  {
    path: "packages/cimd/src/cross-origin-jwks-uri.test.ts",
    checkpoint: "cimd cross-origin JWKS",
  },
  {
    path: "packages/cimd/src/metadata-refresh.test.ts",
    checkpoint: "cimd metadata refresh",
  },
  {
    path: "packages/core/src/oauth2/refresh-access-token.test.ts",
    checkpoint: "core/src/oauth2 refresh tokens",
  },
  {
    path: "packages/oauth-provider/src/cross-origin-jwks-uri.test.ts",
    checkpoint: "oauth-provider cross-origin JWKS",
  },
  {
    path: "packages/oauth-provider/src/revoke.test.ts",
    checkpoint: "oauth-provider revocation",
  },
  {
    path: "packages/passkey/src/passkey-origin.test.ts",
    checkpoint: "passkey origin checks",
  },
  {
    path: "packages/sso/src/linking/org-assignment.security.test.ts",
    checkpoint: "sso org assignment security",
  },
];

type SourceInfo = {
  abs: string;
  rel: string;
  text: string;
  sf: ts.SourceFile;
};

type ReviewedEndpointRule = {
  id: string;
  file: string;
  anchor: string;
  reason: string;
  kind: "skip" | "resolve" | "operation";
  pathExpression?: string;
  matchText?: string;
  matchOperation?: string;
  operation?: string;
  path?: string;
  method?: string;
  activation?: string;
  targets?: ReadonlyArray<{
    operation: string;
    path: string;
    method?: string;
    activation?: string;
  }>;
};

type ConditionalActivation = {
  id: string;
  sourceFile: string;
  registrationSource: string;
  anchor: string;
  activation: string;
  operations?: readonly string[];
  reason: string;
};

// Computed paths and wrappers that cannot be resolved from a literal at the
// call site. Every entry is anchored in the pinned source and validated before
// use; a changed or missing anchor fails the inventory.
const REVIEWED_ENDPOINTS: readonly ReviewedEndpointRule[] = [
  {
    id: "jwt-jwks-default-path",
    file: "packages/better-auth/src/plugins/jwt/index.ts",
    anchor: 'const jwksPath = options?.jwks?.jwksPath ?? "/jwks";',
    reason:
      "getJwks path defaults to /jwks and is overridable with options.jwks.jwksPath",
    kind: "resolve",
    pathExpression: "jwksPath",
    targets: [
      {
        operation: "getJwks",
        path: "/jwks",
        activation: "plugin:jwt?jwks.jwksPath",
      },
    ],
  },
  {
    id: "openapi-reference-default-path",
    file: "packages/better-auth/src/plugins/open-api/index.ts",
    anchor: 'const path = options?.path ?? "/reference";',
    reason:
      "openAPIReference path defaults to /reference and is overridable with options.path",
    kind: "resolve",
    pathExpression: "path",
    targets: [
      {
        operation: "openAPIReference",
        path: "/reference",
        activation: "plugin:open-api?path",
      },
    ],
  },
  {
    id: "siwe-nonce-paths",
    file: "packages/better-auth/src/plugins/siwe/index.ts",
    anchor:
      'const createSiweNonceEndpoint = (path: "/siwe/nonce" | "/siwe/get-nonce") =>',
    reason:
      "The SIWE helper instantiates its nonce endpoint twice with literal paths",
    kind: "resolve",
    pathExpression: "path",
    targets: [
      { operation: "getSiweNonce", path: "/siwe/nonce" },
      { operation: "getNonce", path: "/siwe/get-nonce" },
    ],
  },
  {
    id: "oauth-wrapper-forwarded-branch",
    file: "packages/oauth-provider/src/oauth-endpoint.ts",
    anchor: "return createAuthEndpoint(path, forwarded, handler);",
    reason:
      "createOAuthEndpoint is a wrapper helper, not an endpoint declaration",
    kind: "skip",
    pathExpression: "path",
    matchText: "createAuthEndpoint(path, forwarded, handler)",
  },
  {
    id: "oauth-wrapper-redirect-branch",
    file: "packages/oauth-provider/src/oauth-endpoint.ts",
    anchor: "forwarded as unknown as Options,",
    reason:
      "createOAuthEndpoint is a wrapper helper, not an endpoint declaration",
    kind: "skip",
    pathExpression: "path",
    matchText: "createAuthEndpoint( path, forwarded as unknown as Options",
  },
  {
    id: "oauth2-authorize-operation-key",
    file: "packages/oauth-provider/src/oauth.ts",
    anchor: "const oauth2AuthorizeEndpoint = createOAuthEndpoint(",
    reason:
      "The endpoint is registered under the oauth2Authorize key in endpoints",
    kind: "operation",
    matchOperation: "oauth2AuthorizeEndpoint",
    operation: "oauth2Authorize",
  },
  {
    id: "api-key-delete-all-expired-operation-key",
    file: "packages/api-key/src/routes/delete-all-expired-api-keys.ts",
    anchor: "export function deleteAllExpiredApiKeysEndpoint({",
    reason:
      "The route factory is registered under the deleteAllExpiredApiKeys key",
    kind: "operation",
    matchOperation: "deleteAllExpiredApiKeysEndpoint",
    operation: "deleteAllExpiredApiKeys",
  },
  {
    id: "scim-decommission-operation-key",
    file: "packages/scim/src/connection-decommission.ts",
    anchor: "export function createDecommissionSCIMConnectionEndpoint(",
    reason:
      "The route factory is registered under the decommissionSCIMConnection key",
    kind: "operation",
    matchOperation: "createDecommissionSCIMConnectionEndpoint",
    operation: "decommissionSCIMConnection",
  },
  {
    id: "scim-reconcile-operation-key",
    file: "packages/scim/src/projection.ts",
    anchor: "export function createReconcileSCIMProjectionEndpoint(",
    reason:
      "The route factory is registered under the reconcileSCIMProjection key",
    kind: "operation",
    matchOperation: "createReconcileSCIMProjectionEndpoint",
    operation: "reconcileSCIMProjection",
  },
  {
    id: "organization-has-permission-operation-key",
    file: "packages/better-auth/src/plugins/organization/organization.ts",
    anchor: "const createHasPermission = <O extends OrganizationOptions>",
    reason:
      "The endpoint factory is registered under the hasPermission key",
    kind: "operation",
    matchOperation: "createHasPermission",
    operation: "hasPermission",
  },
];

// Endpoints that are spread into a plugin's endpoint map only when an option
// is enabled. Their declarations are still discovered by the AST walk; this
// table records the conditional registration explicitly.
const CONDITIONAL_ACTIVATIONS: readonly ConditionalActivation[] = [
  {
    id: "organization-teams-endpoints",
    sourceFile: "packages/better-auth/src/plugins/organization/routes/crud-team.ts",
    registrationSource:
      "packages/better-auth/src/plugins/organization/organization.ts",
    anchor: "if (teamSupport) {",
    activation: "plugin:organization?teams.enabled",
    reason: "Team routes are registered only when teams.enabled is true",
  },
  {
    id: "organization-dynamic-access-control-endpoints",
    sourceFile:
      "packages/better-auth/src/plugins/organization/routes/crud-access-control.ts",
    registrationSource:
      "packages/better-auth/src/plugins/organization/organization.ts",
    anchor: "if (opts.dynamicAccessControl?.enabled) {",
    activation: "plugin:organization?dynamicAccessControl.enabled",
    reason:
      "Dynamic role routes are registered only when dynamicAccessControl.enabled is true",
  },
  {
    id: "sso-domain-verification-endpoints",
    sourceFile: "packages/sso/src/routes/domain-verification.ts",
    registrationSource: "packages/sso/src/index.ts",
    anchor: "if (options?.domainVerification?.enabled) {",
    activation: "package:sso?domainVerification.enabled",
    reason:
      "Domain verification routes are registered only when domainVerification.enabled is true",
  },
  {
    id: "stripe-subscription-endpoints",
    sourceFile: "packages/stripe/src/routes.ts",
    registrationSource: "packages/stripe/src/index.ts",
    anchor: "options.subscription?.enabled",
    activation: "package:stripe?subscription.enabled",
    operations: [
      "upgradeSubscription",
      "cancelSubscription",
      "restoreSubscription",
      "listActiveSubscriptions",
      "subscriptionSuccess",
      "createBillingPortal",
    ],
    reason:
      "Subscription routes are registered only when subscription.enabled is true",
  },
];

const sourceCache = new Map<string, Promise<SourceInfo>>();

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const printer = ts.createPrinter({
  removeComments: true,
  newLine: ts.NewLineKind.LineFeed,
});

function normalizeText(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

function printNodeText(source: SourceInfo, node: ts.Node): string {
  return normalizeText(
    printer.printNode(ts.EmitHint.Unspecified, node, source.sf),
  );
}

function relativeSource(root: string, abs: string): string {
  return relative(root, abs).split(sep).join("/");
}

async function isFile(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isFile();
  } catch {
    return false;
  }
}

async function isDirectory(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isDirectory();
  } catch {
    return false;
  }
}

function getSource(abs: string, root: string): Promise<SourceInfo> {
  const key = abs;
  const cached = sourceCache.get(key);
  if (cached) return cached;
  const pending = readFile(abs, "utf8").then((text) => {
    const rel = relativeSource(root, abs);
    return {
      abs,
      rel,
      text,
      sf: ts.createSourceFile(
        rel,
        text,
        ts.ScriptTarget.Latest,
        true,
        ts.ScriptKind.TS,
      ),
    };
  });
  sourceCache.set(key, pending);
  return pending;
}

async function listSourceFiles(
  root: string,
  directory: string,
  includeTests: boolean,
  nameFilter?: (fileName: string) => boolean,
): Promise<SourceInfo[]> {
  const files: string[] = [];
  async function walk(current: string): Promise<void> {
    const entries = await readdir(current, { withFileTypes: true });
    entries.sort((a, b) => compareStrings(a.name, b.name));
    for (const entry of entries) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;
        await walk(path);
      } else if (
        entry.isFile() &&
        path.endsWith(".ts") &&
        !path.endsWith(".d.ts") &&
        (includeTests || !path.endsWith(".test.ts")) &&
        (!nameFilter || nameFilter(entry.name))
      ) {
        files.push(path);
      }
    }
  }
  await walk(directory);
  const sources: SourceInfo[] = [];
  for (const file of files) {
    sources.push(await getSource(file, root));
  }
  return sources;
}

function unwrapExpression(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isAsExpression(current) ||
    ts.isSatisfiesExpression(current) ||
    ts.isParenthesizedExpression(current) ||
    ts.isTypeAssertionExpression(current) ||
    ts.isNonNullExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

function unwrapType(node: ts.TypeNode): ts.TypeNode {
  let current = node;
  while (
    ts.isParenthesizedTypeNode(current) ||
    ts.isOptionalTypeNode(current)
  ) {
    current = current.type;
  }
  return current;
}

function stringLiteralValue(node: ts.Expression | undefined): string | null {
  if (!node) return null;
  const value = unwrapExpression(node);
  if (ts.isStringLiteral(value) || ts.isNoSubstitutionTemplateLiteral(value)) {
    return value.text;
  }
  return null;
}

function propertyNameText(name: ts.PropertyName): string | null {
  if (
    ts.isIdentifier(name) ||
    ts.isStringLiteral(name) ||
    ts.isNumericLiteral(name) ||
    ts.isNoSubstitutionTemplateLiteral(name)
  ) {
    return name.text;
  }
  return null;
}

function hasExportModifier(node: ts.Node): boolean {
  const modifiers = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false;
}

function lineOf(source: SourceInfo, node: ts.Node): number {
  return (
    source.sf.getLineAndCharacterOfPosition(node.getStart(source.sf)).line + 1
  );
}

function sortedRecord(entries: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(entries).sort(compareStrings)) {
    out[key] = entries[key] as string;
  }
  return out;
}

async function resolveLocalModule(
  fromAbs: string,
  specifier: string,
): Promise<string | null> {
  if (!specifier.startsWith(".")) return null;
  const base = resolve(dirname(fromAbs), specifier);
  const candidates = [base];
  if (base.endsWith(".js")) {
    candidates.push(base.slice(0, -3) + ".ts");
  }
  candidates.push(`${base}.ts`, join(base, "index.ts"));
  for (const candidate of candidates) {
    if (await isFile(candidate)) return candidate;
  }
  return null;
}

type ImportBinding = {
  moduleSpecifier: string;
  importedName: string;
  line: number;
  namespace: boolean;
};

function importBindingsFor(source: SourceInfo): Map<string, ImportBinding> {
  const bindings = new Map<string, ImportBinding>();
  for (const statement of source.sf.statements) {
    if (!ts.isImportDeclaration(statement)) continue;
    if (!statement.moduleSpecifier || !ts.isStringLiteral(statement.moduleSpecifier)) {
      continue;
    }
    const moduleSpecifier = statement.moduleSpecifier.text;
    const line = lineOf(source, statement);
    const clause = statement.importClause;
    if (!clause) continue;
    if (clause.name) {
      bindings.set(clause.name.text, {
        moduleSpecifier,
        importedName: "default",
        line,
        namespace: false,
      });
    }
    if (clause.namedBindings) {
      if (ts.isNamedImports(clause.namedBindings)) {
        for (const specifier of clause.namedBindings.elements) {
          bindings.set(specifier.name.text, {
            moduleSpecifier,
            importedName: (specifier.propertyName ?? specifier.name).text,
            line,
            namespace: false,
          });
        }
      } else if (ts.isNamespaceImport(clause.namedBindings)) {
        bindings.set(clause.namedBindings.name.text, {
          moduleSpecifier,
          importedName: "*",
          line,
          namespace: true,
        });
      }
    }
  }
  return bindings;
}

type ResolutionContext = {
  root: string;
  workspaceModuleCache: Map<string, string | null>;
  manifestCache: Map<string, unknown | null>;
};

function createResolutionContext(root: string): ResolutionContext {
  return {
    root,
    workspaceModuleCache: new Map(),
    manifestCache: new Map(),
  };
}

const WORKSPACE_PACKAGE_PREFIXES: ReadonlyArray<[string, string]> = [
  ["@better-auth/core", "core"],
  ["@better-auth/api-key", "api-key"],
  ["@better-auth/cimd", "cimd"],
  ["@better-auth/electron", "electron"],
  ["@better-auth/expo", "expo"],
  ["@better-auth/i18n", "i18n"],
  ["@better-auth/mcp", "mcp"],
  ["@better-auth/oauth-provider", "oauth-provider"],
  ["@better-auth/passkey", "passkey"],
  ["@better-auth/scim", "scim"],
  ["@better-auth/sso", "sso"],
  ["@better-auth/stripe", "stripe"],
  ["better-auth", "better-auth"],
];

async function readPackageManifest(
  ctx: ResolutionContext,
  packageDir: string,
): Promise<unknown | null> {
  const cached = ctx.manifestCache.get(packageDir);
  if (cached !== undefined) return cached;
  try {
    const text = await readFile(join(packageDir, "package.json"), "utf8");
    const manifest: unknown = JSON.parse(text);
    ctx.manifestCache.set(packageDir, manifest);
    return manifest;
  } catch {
    ctx.manifestCache.set(packageDir, null);
    return null;
  }
}

async function resolveWorkspaceModule(
  ctx: ResolutionContext,
  specifier: string,
): Promise<string | null> {
  if (ctx.workspaceModuleCache.has(specifier)) {
    return ctx.workspaceModuleCache.get(specifier) ?? null;
  }
  let result: string | null = null;
  for (const [prefix, dir] of WORKSPACE_PACKAGE_PREFIXES) {
    if (specifier !== prefix && !specifier.startsWith(`${prefix}/`)) continue;
    const rest = specifier === prefix ? "" : specifier.slice(prefix.length + 1);
    const subpath = rest ? `./${rest}` : ".";
    const packageDir = join(ctx.root, "packages", dir);
    const manifest = await readPackageManifest(ctx, packageDir);
    if (
      typeof manifest === "object" &&
      manifest !== null &&
      "exports" in manifest &&
      typeof manifest.exports === "object" &&
      manifest.exports !== null
    ) {
      const exportsMap = manifest.exports as Record<string, unknown>;
      let target = packageExportTarget(exportsMap[subpath]);
      if (!target) {
        for (const [pattern, entry] of Object.entries(exportsMap)) {
          const star = pattern.indexOf("*");
          if (star === -1) continue;
          const before = pattern.slice(0, star);
          const after = pattern.slice(star + 1);
          if (
            !subpath.startsWith(before) ||
            !subpath.endsWith(after) ||
            subpath.length < before.length + after.length
          ) {
            continue;
          }
          const capture = subpath.slice(
            before.length,
            subpath.length - after.length,
          );
          const candidate = packageExportTarget(entry);
          if (candidate) target = candidate.replace("*", capture);
          break;
        }
      }
      if (target) {
        const abs = resolve(packageDir, target);
        if (await isFile(abs)) result = abs;
      }
    }
    break;
  }
  ctx.workspaceModuleCache.set(specifier, result);
  return result;
}

type ResolvedModule = { kind: "local"; abs: string } | { kind: "external" };

async function resolveModuleForSpecifier(
  ctx: ResolutionContext,
  fromSource: SourceInfo,
  specifier: string,
  line: number,
): Promise<ResolvedModule> {
  if (specifier.startsWith(".")) {
    const abs = await resolveLocalModule(fromSource.abs, specifier);
    if (!abs) {
      throw new Error(
        `Unresolved module ${specifier} at ${fromSource.rel}:${line}`,
      );
    }
    return { kind: "local", abs };
  }
  const workspace = await resolveWorkspaceModule(ctx, specifier);
  if (workspace) return { kind: "local", abs: workspace };
  return { kind: "external" };
}

function findLocalVariable(
  sf: ts.SourceFile,
  name: string,
): ts.VariableDeclaration | undefined {
  let found: ts.VariableDeclaration | undefined;
  function visit(node: ts.Node): void {
    if (found) return;
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === name &&
      node.initializer
    ) {
      found = node;
      return;
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return found;
}

function resolveObjectProperties(
  sf: ts.SourceFile,
  expression: ts.Expression | undefined,
  seen = new Set<string>(),
): Map<string, ts.Expression> {
  const map = new Map<string, ts.Expression>();
  if (!expression) return map;
  const node = unwrapExpression(expression);
  if (ts.isIdentifier(node)) {
    if (seen.has(node.text)) return map;
    seen.add(node.text);
    const declaration = findLocalVariable(sf, node.text);
    if (declaration?.initializer) {
      return resolveObjectProperties(sf, declaration.initializer, seen);
    }
    return map;
  }
  if (!ts.isObjectLiteralExpression(node)) return map;
  for (const property of node.properties) {
    if (ts.isPropertyAssignment(property)) {
      const key = propertyNameText(property.name);
      if (key !== null) map.set(key, property.initializer);
    } else if (ts.isShorthandPropertyAssignment(property)) {
      map.set(property.name.text, property.name);
    } else if (ts.isSpreadAssignment(property)) {
      const spread = resolveObjectProperties(
        sf,
        property.expression,
        new Set(seen),
      );
      for (const [key, value] of spread) map.set(key, value);
    }
  }
  return map;
}

function isTrueLiteral(expression: ts.Expression | undefined): boolean {
  if (!expression) return false;
  return unwrapExpression(expression).kind === ts.SyntaxKind.TrueKeyword;
}

type EndpointCallShape = {
  call: ts.CallExpression;
  kind: "auth" | "oauth";
  serverOnly: boolean;
  pathArg: ts.Expression | null;
  optionsArg: ts.Expression;
  handlerArg: ts.Expression;
};

function endpointCallShape(call: ts.CallExpression): EndpointCallShape | null {
  const callee = unwrapExpression(call.expression);
  let kind: "auth" | "oauth" | null = null;
  let serverOnly = false;
  if (ts.isIdentifier(callee) && callee.text === "createAuthEndpoint") {
    kind = "auth";
  } else if (
    ts.isPropertyAccessExpression(callee) &&
    ts.isIdentifier(callee.expression) &&
    callee.expression.text === "createAuthEndpoint" &&
    callee.name.text === "serverOnly"
  ) {
    kind = "auth";
    serverOnly = true;
  } else if (
    ts.isIdentifier(callee) &&
    callee.text === "createOAuthEndpoint"
  ) {
    kind = "oauth";
  }
  if (!kind) return null;

  const args = call.arguments;
  let pathArg: ts.Expression | null = null;
  let optionsArg: ts.Expression | undefined;
  let handlerArg: ts.Expression | undefined;

  if (kind === "auth") {
    if (serverOnly) {
      optionsArg = args[0];
      handlerArg = args[1];
    } else if (args.length === 2) {
      optionsArg = args[0];
      handlerArg = args[1];
      serverOnly = true;
    } else if (args.length === 3) {
      pathArg = args[0] ?? null;
      optionsArg = args[1];
      handlerArg = args[2];
    }
  } else if (args.length === 3) {
    pathArg = args[0] ?? null;
    optionsArg = args[1];
    handlerArg = args[2];
  }

  if (!optionsArg || !handlerArg) {
    throw new Error(
      `Unresolved ${kind} endpoint call arguments at line ${call.getStart()}`,
    );
  }
  return { call, kind, serverOnly, pathArg, optionsArg, handlerArg };
}

function operationNameForCall(call: ts.CallExpression): string {
  let current: ts.Node | undefined = call.parent;
  while (current) {
    if (ts.isPropertyAssignment(current)) {
      const name = propertyNameText(current.name);
      if (name) return name;
    } else if (ts.isVariableDeclaration(current) && ts.isIdentifier(current.name)) {
      return current.name.text;
    } else if (ts.isFunctionDeclaration(current) && current.name) {
      return current.name.text;
    } else if (ts.isMethodDeclaration(current)) {
      const name = propertyNameText(current.name);
      if (name) return name;
    } else if (ts.isPropertyDeclaration(current)) {
      const name = propertyNameText(current.name);
      if (name) return name;
    }
    current = current.parent;
  }
  return "anonymous";
}

function resolveMethods(
  source: SourceInfo,
  optionsArg: ts.Expression,
): string[] {
  const properties = resolveObjectProperties(source.sf, optionsArg);
  const methodExpression = properties.get("method");
  if (!methodExpression) {
    throw new Error(`Unresolved endpoint method (missing) in ${source.rel}`);
  }
  const value = unwrapExpression(methodExpression);
  if (ts.isStringLiteral(value) || ts.isNoSubstitutionTemplateLiteral(value)) {
    return [value.text];
  }
  if (ts.isArrayLiteralExpression(value)) {
    const methods: string[] = [];
    for (const element of value.elements) {
      const method = stringLiteralValue(element);
      if (method === null) {
        throw new Error(
          `Unresolved endpoint method array in ${source.rel}: ${normalizeText(value.getText(source.sf))}`,
        );
      }
      methods.push(method);
    }
    if (methods.length > 0) return methods;
  }
  throw new Error(
    `Unresolved endpoint method in ${source.rel}: ${normalizeText(value.getText(source.sf))}`,
  );
}

function endpointVisibility(
  source: SourceInfo,
  shape: EndpointCallShape,
  path: string,
): "public" | "server-only" {
  if (shape.serverOnly || path === "") return "server-only";
  const properties = resolveObjectProperties(source.sf, shape.optionsArg);
  const metadata = properties.get("metadata");
  if (metadata) {
    const metadataProps = resolveObjectProperties(source.sf, metadata);
    if (isTrueLiteral(metadataProps.get("SERVER_ONLY"))) return "server-only";
  }
  return "public";
}

function endpointSchema(
  source: SourceInfo,
  optionsArg: ts.Expression,
): Record<string, string> {
  const properties = resolveObjectProperties(source.sf, optionsArg);
  const schema: Record<string, string> = {};
  for (const field of ["body", "params", "query"]) {
    const expression = properties.get(field);
    if (expression) {
      schema[field] = printNodeText(source, expression);
    }
  }
  return sortedRecord(schema);
}

type ValueDeclaration = {
  source: SourceInfo;
  node: ts.Node;
};

type ErrorScanContext = {
  resolution: ResolutionContext;
  errorCache: Map<string, string[]>;
  exportValueCache: Map<string, ValueDeclaration | "external" | null>;
  importCache: Map<string, Map<string, ImportBinding>>;
};

function createErrorScanContext(root: string): ErrorScanContext {
  return {
    resolution: createResolutionContext(root),
    errorCache: new Map(),
    exportValueCache: new Map(),
    importCache: new Map(),
  };
}

function getImportBindings(
  ctx: ErrorScanContext,
  source: SourceInfo,
): Map<string, ImportBinding> {
  let bindings = ctx.importCache.get(source.abs);
  if (!bindings) {
    bindings = importBindingsFor(source);
    ctx.importCache.set(source.abs, bindings);
  }
  return bindings;
}

function bindingNameIncludes(name: ts.BindingName, target: string): boolean {
  if (ts.isIdentifier(name)) return name.text === target;
  for (const element of name.elements) {
    if (ts.isOmittedExpression(element)) continue;
    if (bindingNameIncludes(element.name, target)) return true;
  }
  return false;
}

function findTopLevelValueDeclaration(
  source: SourceInfo,
  name: string,
  exportedOnly: boolean,
): ts.Node | null {
  for (const statement of source.sf.statements) {
    if (exportedOnly && !hasExportModifier(statement)) continue;
    if (
      ts.isVariableStatement(statement) &&
      ts.isVariableDeclarationList(statement.declarationList)
    ) {
      for (const declaration of statement.declarationList.declarations) {
        if (bindingNameIncludes(declaration.name, name)) {
          return declaration;
        }
      }
    } else if (
      (ts.isFunctionDeclaration(statement) ||
        ts.isClassDeclaration(statement)) &&
      statement.name?.text === name
    ) {
      return statement;
    } else if (
      ts.isEnumDeclaration(statement) &&
      statement.name.text === name
    ) {
      return statement;
    }
  }
  return null;
}

async function resolveExportedValue(
  ctx: ErrorScanContext,
  absFile: string,
  name: string,
  seen = new Set<string>(),
): Promise<ValueDeclaration | "external" | null> {
  const cacheKey = `${absFile}#${name}`;
  const cached = ctx.exportValueCache.get(cacheKey);
  if (cached !== undefined) return cached;
  if (seen.has(cacheKey)) return null;
  const nextSeen = new Set(seen);
  nextSeen.add(cacheKey);
  const source = await getSource(absFile, ctx.resolution.root);
  const direct = findTopLevelValueDeclaration(source, name, true);
  if (direct) {
    const result = { source, node: direct };
    ctx.exportValueCache.set(cacheKey, result);
    return result;
  }
  const bindings = getImportBindings(ctx, source);
  let result: ValueDeclaration | "external" | null = null;
  for (const statement of source.sf.statements) {
    if (!ts.isExportDeclaration(statement) || statement.isTypeOnly) continue;
    if (statement.exportClause && ts.isNamedExports(statement.exportClause)) {
      for (const specifier of statement.exportClause.elements) {
        if (specifier.isTypeOnly || specifier.name.text !== name) continue;
        const localName = (specifier.propertyName ?? specifier.name).text;
        if (
          statement.moduleSpecifier &&
          ts.isStringLiteral(statement.moduleSpecifier)
        ) {
          const mod = await resolveModuleForSpecifier(
            ctx.resolution,
            source,
            statement.moduleSpecifier.text,
            lineOf(source, statement),
          );
          if (mod.kind === "external") {
            result = "external";
            break;
          }
          const found = await resolveExportedValue(
            ctx,
            mod.abs,
            localName,
            nextSeen,
          );
          if (!found) {
            throw new Error(
              `Unresolved helper export ${name} from ${statement.moduleSpecifier.text} at ${source.rel}:${lineOf(source, statement)}`,
            );
          }
          result = found;
          break;
        }
        const local = findTopLevelValueDeclaration(source, localName, false);
        if (local) {
          result = { source, node: local };
          break;
        }
        const binding = bindings.get(localName);
        if (binding) {
          if (binding.namespace) {
            result = "external";
            break;
          }
          const mod = await resolveModuleForSpecifier(
            ctx.resolution,
            source,
            binding.moduleSpecifier,
            binding.line,
          );
          if (mod.kind === "external") {
            result = "external";
            break;
          }
          const found = await resolveExportedValue(
            ctx,
            mod.abs,
            binding.importedName,
            nextSeen,
          );
          if (!found) {
            throw new Error(
              `Unresolved helper export ${name} from ${binding.moduleSpecifier} at ${source.rel}:${lineOf(source, statement)}`,
            );
          }
          result = found;
          break;
        }
      }
      if (result) break;
    } else if (
      !statement.exportClause &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      const mod = await resolveModuleForSpecifier(
        ctx.resolution,
        source,
        statement.moduleSpecifier.text,
        lineOf(source, statement),
      );
      if (mod.kind === "external") continue;
      const found = await resolveExportedValue(
        ctx,
        mod.abs,
        name,
        nextSeen,
      );
      if (found) {
        result = found;
        break;
      }
    }
  }
  ctx.exportValueCache.set(cacheKey, result);
  return result;
}

function findScopedLocalValue(node: ts.Node, name: string): ts.Node | null {
  let current: ts.Node | undefined = node.parent;
  while (current) {
    let statements: ts.NodeArray<ts.Statement> | undefined;
    if (ts.isSourceFile(current)) {
      statements = current.statements;
    } else if (ts.isBlock(current)) {
      statements = current.statements;
    } else if (
      ts.isFunctionDeclaration(current) ||
      ts.isFunctionExpression(current) ||
      ts.isArrowFunction(current) ||
      ts.isMethodDeclaration(current) ||
      ts.isConstructorDeclaration(current) ||
      ts.isGetAccessorDeclaration(current) ||
      ts.isSetAccessorDeclaration(current)
    ) {
      for (const parameter of current.parameters) {
        if (bindingNameIncludes(parameter.name, name)) return parameter;
      }
      const body = current.body;
      if (body && ts.isBlock(body)) statements = body.statements;
    }
    if (statements) {
      for (const statement of statements) {
        if (
          ts.isFunctionDeclaration(statement) &&
          statement.name?.text === name
        ) {
          return statement;
        }
        if (ts.isVariableStatement(statement)) {
          for (const declaration of statement.declarationList.declarations) {
            if (
              bindingNameIncludes(declaration.name, name) &&
              declaration.initializer
            ) {
              return declaration;
            }
          }
        }
        if (ts.isClassDeclaration(statement) && statement.name?.text === name) {
          return statement;
        }
        if (ts.isEnumDeclaration(statement) && statement.name.text === name) {
          return statement;
        }
      }
    }
    current = current.parent;
  }
  return null;
}

type BindingResolution =
  | { kind: "local"; source: SourceInfo; node: ts.Node }
  | { kind: "external" }
  | { kind: "unresolved" };

async function resolveBinding(
  ctx: ErrorScanContext,
  source: SourceInfo,
  siteNode: ts.Node,
  name: string,
): Promise<BindingResolution> {
  const local = findScopedLocalValue(siteNode, name);
  if (local) return { kind: "local", source, node: local };
  const binding = getImportBindings(ctx, source).get(name);
  if (!binding) return { kind: "unresolved" };
  if (binding.namespace) return { kind: "external" };
  const mod = await resolveModuleForSpecifier(
    ctx.resolution,
    source,
    binding.moduleSpecifier,
    binding.line,
  );
  if (mod.kind === "external") return { kind: "external" };
  const found = await resolveExportedValue(
    ctx,
    mod.abs,
    binding.importedName,
    new Set(),
  );
  if (!found) {
    throw new Error(
      `Unresolved helper ${name} imported from ${binding.moduleSpecifier} at ${source.rel}:${binding.line}`,
    );
  }
  if (found === "external") return { kind: "external" };
  return { kind: "local", source: found.source, node: found.node };
}

function isErrorCodeObjectIdentifier(
  ctx: ErrorScanContext,
  source: SourceInfo,
  name: string,
  siteNode: ts.Node,
  seen = new Set<string>(),
): boolean {
  if (name === "BASE_ERROR_CODES" || name.endsWith("_ERROR_CODES")) {
    return true;
  }
  const binding = getImportBindings(ctx, source).get(name);
  if (binding) {
    if (
      binding.importedName === "BASE_ERROR_CODES" ||
      binding.importedName.endsWith("_ERROR_CODES")
    ) {
      return true;
    }
  }
  const key = `${source.abs}:${name}:${siteNode.pos}`;
  if (seen.has(key)) return false;
  const local =
    findScopedLocalValue(siteNode, name) ??
    findTopLevelValueDeclaration(source, name, false);
  if (!local) return false;
  if (ts.isVariableDeclaration(local) && local.initializer) {
    const init = unwrapExpression(local.initializer);
    if (ts.isIdentifier(init)) {
      return isErrorCodeObjectIdentifier(
        ctx,
        source,
        init.text,
        local,
        new Set([...seen, key]),
      );
    }
    if (ts.isCallExpression(init)) {
      const calleeText = normalizeText(init.expression.getText(source.sf));
      if (
        calleeText === "defineErrorCodes" ||
        calleeText.endsWith(".defineErrorCodes")
      ) {
        return true;
      }
    }
    if (ts.isPropertyAccessExpression(init)) {
      if (errorCodeNameFromMember(ctx, source, init, local)) return true;
    }
  }
  return false;
}

function errorCodeNameFromMember(
  ctx: ErrorScanContext,
  source: SourceInfo,
  expression: ts.Expression,
  siteNode: ts.Node,
): string | null {
  const value = unwrapExpression(expression);
  if (!ts.isPropertyAccessExpression(value)) return null;
  const object = unwrapExpression(value.expression);
  if (
    ts.isIdentifier(object) &&
    isErrorCodeObjectIdentifier(ctx, source, object.text, siteNode)
  ) {
    return value.name.text;
  }
  if (ts.isPropertyAccessExpression(object)) {
    const inner = errorCodeNameFromMember(ctx, source, object, siteNode);
    if (inner) return inner;
  }
  return null;
}

function extractErrorCodeNames(
  ctx: ErrorScanContext,
  source: SourceInfo,
  expression: ts.Expression,
  siteNode: ts.Node,
  seen = new Set<string>(),
): string[] {
  const value = unwrapExpression(expression);
  if (ts.isStringLiteral(value) || ts.isNoSubstitutionTemplateLiteral(value)) {
    return [value.text];
  }
  if (ts.isPropertyAccessExpression(value)) {
    const code = errorCodeNameFromMember(ctx, source, value, siteNode);
    if (code) return [code];
  }
  if (ts.isIdentifier(value)) {
    const key = `${source.abs}:${value.text}:${siteNode.pos}`;
    if (seen.has(key)) return [];
    const local =
      findScopedLocalValue(siteNode, value.text) ??
      findTopLevelValueDeclaration(source, value.text, false);
    if (local && ts.isVariableDeclaration(local) && local.initializer) {
      return extractErrorCodeNames(
        ctx,
        source,
        local.initializer,
        local,
        new Set([...seen, key]),
      );
    }
  }
  return [];
}

async function scanMiddlewareExpression(
  ctx: ErrorScanContext,
  source: SourceInfo,
  expression: ts.Expression,
  errors: Set<string>,
  visited: Set<string>,
): Promise<void> {
  const value = unwrapExpression(expression);
  const target = ts.isCallExpression(value)
    ? unwrapExpression(value.expression)
    : value;
  if (ts.isIdentifier(target)) {
    const name = target.text;
    const binding = await resolveBinding(ctx, source, value, name);
    if (binding.kind === "local") {
      await scanResolvedValue(ctx, binding.source, binding.node, errors, visited);
      return;
    }
    if (binding.kind === "external") return;
    throw new Error(
      `Unresolved middleware error source ${name} at ${source.rel}:${lineOf(source, value)}`,
    );
  }
  if (ts.isPropertyAccessExpression(target)) return;
  await scanNodeErrors(ctx, source, value, errors, visited);
}

async function scanMiddlewareList(
  ctx: ErrorScanContext,
  source: SourceInfo,
  expression: ts.Expression,
  errors: Set<string>,
  visited: Set<string>,
): Promise<void> {
  const value = unwrapExpression(expression);
  if (ts.isArrayLiteralExpression(value)) {
    for (const element of value.elements) {
      if (ts.isSpreadElement(element)) {
        await scanMiddlewareExpression(
          ctx,
          source,
          element.expression,
          errors,
          visited,
        );
      } else {
        await scanMiddlewareExpression(ctx, source, element, errors, visited);
      }
    }
    return;
  }
  await scanMiddlewareExpression(ctx, source, value, errors, visited);
}

const HELPER_SKIP_NAMES = new Set([
  "createAuthEndpoint",
  "createOAuthEndpoint",
  "createAuthMiddleware",
  "createMiddleware",
  "createEndpoint",
  "defineErrorCodes",
  "APIError",
]);

function isEndpointDeclaration(node: ts.Node): boolean {
  let found = false;
  function visit(child: ts.Node): void {
    if (found) return;
    if (ts.isCallExpression(child)) {
      const callee = unwrapExpression(child.expression);
      if (ts.isIdentifier(callee) && callee.text === "createAuthEndpoint") {
        found = true;
        return;
      }
      if (ts.isIdentifier(callee) && callee.text === "createOAuthEndpoint") {
        found = true;
        return;
      }
      if (
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        callee.expression.text === "createAuthEndpoint"
      ) {
        found = true;
        return;
      }
    }
    ts.forEachChild(child, visit);
  }
  visit(node);
  return found;
}

async function scanResolvedValue(
  ctx: ErrorScanContext,
  source: SourceInfo,
  node: ts.Node,
  errors: Set<string>,
  visited: Set<string>,
): Promise<void> {
  if (isEndpointDeclaration(node)) return;
  if (ts.isVariableDeclaration(node) && node.initializer) {
    const init = unwrapExpression(node.initializer);
    if (ts.isIdentifier(init)) {
      const binding = await resolveBinding(ctx, source, node, init.text);
      if (binding.kind === "local") {
        await scanResolvedValue(
          ctx,
          binding.source,
          binding.node,
          errors,
          visited,
        );
        return;
      }
    }
  }
  await scanNodeErrors(ctx, source, node, errors, visited);
}

async function scanNodeErrors(
  ctx: ErrorScanContext,
  source: SourceInfo,
  node: ts.Node,
  errors: Set<string>,
  visited: Set<string>,
): Promise<void> {
  const key = `${source.abs}:${node.pos}:${node.end}`;
  if (visited.has(key)) return;
  const cached = ctx.errorCache.get(key);
  if (cached) {
    for (const error of cached) errors.add(error);
    return;
  }
  visited.add(key);
  const localErrors = new Set<string>();
  const calls: ts.CallExpression[] = [];
  const newExpressions: ts.NewExpression[] = [];
  const objectLiterals: ts.ObjectLiteralExpression[] = [];
  function collect(child: ts.Node): void {
    if (ts.isCallExpression(child)) calls.push(child);
    else if (ts.isNewExpression(child)) newExpressions.push(child);
    else if (ts.isObjectLiteralExpression(child)) objectLiterals.push(child);
    ts.forEachChild(child, collect);
  }
  collect(node);

  for (const call of calls) {
    const callee = unwrapExpression(call.expression);
    const calleeText = normalizeText(callee.getText(source.sf));
    if (calleeText === "APIError.from" || calleeText === "APIError.fromStatus") {
      const body = call.arguments[1];
      if (body) {
        const value = unwrapExpression(body);
        if (ts.isObjectLiteralExpression(value)) {
          const properties = resolveObjectProperties(source.sf, value);
          const code = properties.get("code");
          if (code) {
            for (const error of extractErrorCodeNames(ctx, source, code, call)) {
              localErrors.add(error);
            }
          }
        } else {
          for (const error of extractErrorCodeNames(ctx, source, body, call)) {
            localErrors.add(error);
          }
        }
      } else {
        const status = stringLiteralValue(call.arguments[0]);
        if (status !== null) localErrors.add(status);
      }
      continue;
    }
    if (
      ts.isPropertyAccessExpression(callee) &&
      callee.name.text === "error" &&
      ts.isIdentifier(callee.expression) &&
      callee.expression.text === "ctx"
    ) {
      const argument = call.arguments[0];
      if (argument) {
        for (const error of extractErrorCodeNames(ctx, source, argument, call)) {
          localErrors.add(error);
        }
      }
      continue;
    }
    if (
      ts.isIdentifier(callee) &&
      (callee.text === "createAuthMiddleware" ||
        callee.text === "createMiddleware")
    ) {
      const first = call.arguments[0];
      if (first) {
        const properties = resolveObjectProperties(source.sf, first);
        const use = properties.get("use");
        if (use) {
          await scanMiddlewareList(ctx, source, use, localErrors, visited);
        }
      }
      continue;
    }
    if (ts.isIdentifier(callee)) {
      const name = callee.text;
      if (HELPER_SKIP_NAMES.has(name)) continue;
      const binding = await resolveBinding(ctx, source, call, name);
      if (binding.kind === "local") {
        await scanResolvedValue(
          ctx,
          binding.source,
          binding.node,
          localErrors,
          visited,
        );
      }
    } else if (ts.isPropertyAccessExpression(callee)) {
      const object = unwrapExpression(callee.expression);
      if (ts.isIdentifier(object)) {
        const binding = getImportBindings(ctx, source).get(object.text);
        if (binding?.namespace) {
          const mod = await resolveModuleForSpecifier(
            ctx.resolution,
            source,
            binding.moduleSpecifier,
            binding.line,
          );
          if (mod.kind === "local") {
            const found = await resolveExportedValue(
              ctx,
              mod.abs,
              callee.name.text,
              new Set(),
            );
            if (found && found !== "external") {
              await scanResolvedValue(
                ctx,
                found.source,
                found.node,
                localErrors,
                visited,
              );
            }
          }
        }
      }
    }
  }

  for (const expression of newExpressions) {
    const calleeText = normalizeText(expression.expression.getText(source.sf));
    if (calleeText !== "APIError") continue;
    const body = expression.arguments?.[1];
    let foundCode = false;
    if (body) {
      const value = unwrapExpression(body);
      if (ts.isObjectLiteralExpression(value)) {
        const properties = resolveObjectProperties(source.sf, value);
        const code = properties.get("code");
        if (code) {
          for (const error of extractErrorCodeNames(
            ctx,
            source,
            code,
            expression,
          )) {
            localErrors.add(error);
            foundCode = true;
          }
        }
      } else {
        for (const error of extractErrorCodeNames(
          ctx,
          source,
          body,
          expression,
        )) {
          localErrors.add(error);
          foundCode = true;
        }
      }
    }
    if (!foundCode) {
      const status = stringLiteralValue(expression.arguments?.[0]);
      if (status !== null) localErrors.add(status);
    }
  }

  for (const object of objectLiterals) {
    const properties = resolveObjectProperties(source.sf, object);
    if (!properties.has("message") || !properties.has("code")) continue;
    const code = properties.get("code");
    if (!code) continue;
    for (const error of extractErrorCodeNames(ctx, source, code, object)) {
      localErrors.add(error);
    }
  }

  ctx.errorCache.set(key, [...localErrors].sort(compareStrings));
  for (const error of localErrors) errors.add(error);
}

async function collectPublicErrors(
  ctx: ErrorScanContext,
  source: SourceInfo,
  call: ts.CallExpression,
  optionsArg: ts.Expression,
): Promise<string[]> {
  const errors = new Set<string>();
  const visited = new Set<string>();
  await scanNodeErrors(ctx, source, call, errors, visited);
  const properties = resolveObjectProperties(source.sf, optionsArg);
  const use = properties.get("use");
  if (use) {
    await scanMiddlewareList(ctx, source, use, errors, visited);
  }
  return [...errors].sort(compareStrings);
}

function validateReviewedSources(
  sources: Map<string, SourceInfo>,
): void {
  for (const rule of REVIEWED_ENDPOINTS) {
    const source = sources.get(rule.file);
    if (!source) {
      throw new Error(`Reviewed entry ${rule.id} references missing file ${rule.file}`);
    }
    if (!source.text.includes(rule.anchor)) {
      throw new Error(
        `Reviewed entry ${rule.id} anchor not found in ${rule.file}: ${rule.anchor}`,
      );
    }
  }
  for (const rule of CONDITIONAL_ACTIVATIONS) {
    const source = sources.get(rule.registrationSource);
    if (!source) {
      throw new Error(
        `Conditional activation ${rule.id} references missing file ${rule.registrationSource}`,
      );
    }
    if (!source.text.includes(rule.anchor)) {
      throw new Error(
        `Conditional activation ${rule.id} anchor not found in ${rule.registrationSource}: ${rule.anchor}`,
      );
    }
  }
}

type RowSink = (row: InventoryRow) => void;

async function addEndpointRows(options: {
  source: SourceInfo;
  call: ts.CallExpression;
  feature: string;
  operation: string;
  visibility: "public" | "server-only";
  path: string;
  methods: string[];
  activation: string;
  optionsArg: ts.Expression;
  sink: RowSink;
  errorContext: ErrorScanContext;
}): Promise<void> {
  const {
    source,
    call,
    feature,
    operation,
    visibility,
    path,
    methods,
    activation,
    optionsArg,
    sink,
    errorContext,
  } = options;
  const schema = endpointSchema(source, optionsArg);
  const publicErrors = await collectPublicErrors(
    errorContext,
    source,
    call,
    optionsArg,
  );
  const line = lineOf(source, call);
  const mode = visibility === "server-only" ? "library" : "http";
  for (const method of methods) {
    sink({
      feature,
      operation,
      visibility,
      method,
      path,
      mode,
      source: source.rel,
      line,
      activation,
      schema,
      publicErrors,
      status: "uncovered",
    });
  }
}

async function scanEndpointSource(options: {
  source: SourceInfo;
  feature: string;
  defaultActivation: string;
  sink: RowSink;
  matchedRules: Set<string>;
  matchedConditionals: Set<string>;
  errorContext: ErrorScanContext;
}): Promise<void> {
  const {
    source,
    feature,
    defaultActivation,
    sink,
    matchedRules,
    matchedConditionals,
    errorContext,
  } = options;
  const fileRules = REVIEWED_ENDPOINTS.filter((rule) => rule.file === source.rel);
  const conditionalRules = CONDITIONAL_ACTIVATIONS.filter(
    (rule) => rule.sourceFile === source.rel,
  );
  const callNodes: ts.CallExpression[] = [];
  function collect(node: ts.Node): void {
    if (ts.isCallExpression(node) && endpointCallShape(node)) {
      callNodes.push(node);
    }
    ts.forEachChild(node, collect);
  }
  collect(source.sf);

  for (const node of callNodes) {
    const shape = endpointCallShape(node);
    if (!shape) continue;
    const computedOperation = operationNameForCall(node);
    const callText = normalizeText(node.getText(source.sf));
    let resolvedOperation = computedOperation;
    const operationRule = fileRules.find(
      (rule) =>
        rule.kind === "operation" &&
        rule.matchOperation === computedOperation,
    );
    if (operationRule) {
      matchedRules.add(operationRule.id);
      resolvedOperation = operationRule.operation ?? resolvedOperation;
    }

    const pathText = shape.pathArg
      ? normalizeText(shape.pathArg.getText(source.sf))
      : null;
    const pathRule = fileRules.find((rule) => {
      if (rule.kind === "operation") return false;
      if (rule.pathExpression !== pathText) return false;
      if (rule.matchText && !callText.includes(normalizeText(rule.matchText))) {
        return false;
      }
      return true;
    });
    if (pathRule) matchedRules.add(pathRule.id);
    if (pathRule?.kind === "skip") {
      // The wrapper helper is reviewed and intentionally not an endpoint.
      continue;
    }

    let literalPath: string | null = null;
    if (shape.pathArg === null) {
      literalPath = "";
    } else {
      literalPath = stringLiteralValue(shape.pathArg);
    }

    if (literalPath === null) {
      if (!pathRule || pathRule.kind !== "resolve") {
        throw new Error(
          `Unresolved endpoint path in ${source.rel}:${lineOf(source, node)}: ${pathText ?? "<missing>"}`,
        );
      }
      const targets = pathRule.targets ?? [
        {
          operation: pathRule.operation ?? computedOperation,
          path: pathRule.path ?? "",
          ...(pathRule.method ? { method: pathRule.method } : {}),
          ...(pathRule.activation
            ? { activation: pathRule.activation }
            : {}),
        },
      ];
      const methods = resolveMethods(source, shape.optionsArg);
      for (const target of targets) {
        const operation = target.operation;
        const activation =
          target.activation ??
          conditionalActivationFor(
            conditionalRules,
            operation,
            matchedConditionals,
          ) ??
          defaultActivation;
        const targetMethods = target.method ? [target.method] : methods;
        const visibility = endpointVisibility(source, shape, target.path);
        await addEndpointRows({
          source,
          call: node,
          feature,
          operation,
          visibility,
          path: target.path,
          methods: targetMethods,
          activation,
          optionsArg: shape.optionsArg,
          sink,
          errorContext,
        });
      }
      continue;
    }

    const methods = resolveMethods(source, shape.optionsArg);
    const visibility = endpointVisibility(source, shape, literalPath);
    const activation =
      conditionalActivationFor(
        conditionalRules,
        resolvedOperation,
        matchedConditionals,
      ) ?? defaultActivation;
    await addEndpointRows({
      source,
      call: node,
      feature,
      operation: resolvedOperation,
      visibility,
      path: literalPath,
      methods,
      activation,
      optionsArg: shape.optionsArg,
      sink,
      errorContext,
    });
  }
}

function conditionalActivationFor(
  rules: readonly ConditionalActivation[],
  operation: string,
  matched: Set<string>,
): string | null {
  for (const rule of rules) {
    if (!rule.operations || rule.operations.includes(operation)) {
      matched.add(rule.id);
      return rule.activation;
    }
  }
  return null;
}

function routeExportName(expression: ts.Expression | undefined): string | null {
  if (!expression) return null;
  const value = unwrapExpression(expression);
  if (ts.isIdentifier(value)) return value.text;
  if (ts.isCallExpression(value)) {
    const callee = unwrapExpression(value.expression);
    if (ts.isIdentifier(callee)) return callee.text;
    if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
  }
  return null;
}

function findEndpointCallInDeclaration(
  node: ts.Node,
): ts.CallExpression | null {
  const calls: ts.CallExpression[] = [];
  function visit(child: ts.Node): void {
    if (ts.isCallExpression(child) && endpointCallShape(child)) {
      calls.push(child);
    }
    ts.forEachChild(child, visit);
  }
  visit(node);
  if (calls.length === 1) return calls[0] ?? null;
  if (calls.length > 1) {
    throw new Error(
      `Expected one endpoint call in route declaration, found ${calls.length}`,
    );
  }
  return null;
}

function scanCoreEndpoints(options: {
  root: string;
  sink: RowSink;
  paths: Set<string>;
  http: Set<string>;
  errorContext: ErrorScanContext;
}): Promise<void> {
  const { root, sink, paths, http, errorContext } = options;
  return (async () => {
    const apiDir = join(root, "packages/better-auth/src/api");
    const indexSource = await getSource(join(apiDir, "index.ts"), root);
    let getEndpointsNode: ts.FunctionDeclaration | undefined;
    for (const statement of indexSource.sf.statements) {
      if (
        ts.isFunctionDeclaration(statement) &&
        statement.name?.text === "getEndpoints"
      ) {
        getEndpointsNode = statement;
      }
    }
    if (!getEndpointsNode?.body) {
      throw new Error("Could not find getEndpoints in core api/index.ts");
    }

    const registry = new Map<string, string>();
    let baseEndpointsObject: ts.ObjectLiteralExpression | undefined;
    let endpointsObject: ts.ObjectLiteralExpression | undefined;
    function visit(node: ts.Node): void {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
        if (
          node.name.text === "baseEndpoints" &&
          node.initializer &&
          ts.isObjectLiteralExpression(unwrapExpression(node.initializer))
        ) {
          baseEndpointsObject = unwrapExpression(
            node.initializer,
          ) as ts.ObjectLiteralExpression;
        } else if (
          node.name.text === "endpoints" &&
          node.initializer &&
          ts.isObjectLiteralExpression(unwrapExpression(node.initializer))
        ) {
          endpointsObject = unwrapExpression(
            node.initializer,
          ) as ts.ObjectLiteralExpression;
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(getEndpointsNode.body);
    if (!baseEndpointsObject || !endpointsObject) {
      throw new Error("Could not find core endpoint registries");
    }

    for (const property of baseEndpointsObject.properties) {
      if (ts.isPropertyAssignment(property)) {
        const key = propertyNameText(property.name);
        const exportName = routeExportName(property.initializer);
        if (!key || !exportName) {
          throw new Error(
            `Unresolved core registry entry: ${normalizeText(property.getText(indexSource.sf))}`,
          );
        }
        registry.set(key, exportName);
      } else if (ts.isShorthandPropertyAssignment(property)) {
        registry.set(property.name.text, property.name.text);
      }
    }
    for (const property of endpointsObject.properties) {
      if (ts.isPropertyAssignment(property)) {
        const key = propertyNameText(property.name);
        const exportName = routeExportName(property.initializer);
        if (!key || !exportName) {
          throw new Error(
            `Unresolved core registry entry: ${normalizeText(property.getText(indexSource.sf))}`,
          );
        }
        registry.set(key, exportName);
      } else if (ts.isShorthandPropertyAssignment(property)) {
        registry.set(property.name.text, property.name.text);
      }
    }

    const routesIndex = await getSource(join(apiDir, "routes/index.ts"), root);
    const routeExports = new Map<
      string,
      { source: SourceInfo; node: ts.Node }
    >();
    for (const statement of routesIndex.sf.statements) {
      if (
        ts.isExportDeclaration(statement) &&
        !statement.exportClause &&
        statement.moduleSpecifier &&
        ts.isStringLiteral(statement.moduleSpecifier)
      ) {
        const target = await resolveLocalModule(
          routesIndex.abs,
          statement.moduleSpecifier.text,
        );
        if (!target) {
          throw new Error(
            `Unresolved core route module ${statement.moduleSpecifier.text}`,
          );
        }
        const source = await getSource(target, root);
        for (const child of source.sf.statements) {
          if (!hasExportModifier(child)) continue;
          if (ts.isVariableStatement(child)) {
            for (const declaration of child.declarationList.declarations) {
              if (ts.isIdentifier(declaration.name)) {
                routeExports.set(declaration.name.text, {
                  source,
                  node: declaration,
                });
              }
            }
          } else if (
            (ts.isFunctionDeclaration(child) || ts.isClassDeclaration(child)) &&
            child.name
          ) {
            routeExports.set(child.name.text, { source, node: child });
          }
        }
      }
    }

    for (const [operation, exportName] of [...registry.entries()].sort((a, b) =>
      compareStrings(a[0], b[0]),
    )) {
      const route = routeExports.get(exportName);
      if (!route) {
        throw new Error(
          `Unresolved core operation ${operation}: export ${exportName} not found`,
        );
      }
      const call = findEndpointCallInDeclaration(route.node);
      if (!call) {
        throw new Error(
          `Unresolved core operation ${operation}: no endpoint call in ${route.source.rel}`,
        );
      }
      const shape = endpointCallShape(call);
      if (!shape) {
        throw new Error(`Unresolved core endpoint call for ${operation}`);
      }
      let path: string;
      if (shape.pathArg === null) {
        path = "";
      } else {
        const literal = stringLiteralValue(shape.pathArg);
        if (literal === null) {
          throw new Error(
            `Unresolved core endpoint path for ${operation}: ${normalizeText(shape.pathArg.getText(route.source.sf))}`,
          );
        }
        path = literal;
      }
      const methods = resolveMethods(route.source, shape.optionsArg);
      const visibility = endpointVisibility(route.source, shape, path);
      await addEndpointRows({
        source: route.source,
        call,
        feature: "core",
        operation,
        visibility,
        path,
        methods,
        activation: "core",
        optionsArg: shape.optionsArg,
        sink,
        errorContext,
      });
      if (visibility === "public") {
        paths.add(path);
        for (const method of methods) http.add(`${method} ${path}`);
      }
    }
  })();
}

async function pluginModuleDirs(root: string): Promise<string[]> {
  const indexSource = await getSource(
    join(root, "packages/better-auth/src/plugins/index.ts"),
    root,
  );
  const dirs = new Set<string>();
  for (const statement of indexSource.sf.statements) {
    if (
      ts.isExportDeclaration(statement) &&
      !statement.exportClause &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier) &&
      statement.moduleSpecifier.text.startsWith("./")
    ) {
      const dir = statement.moduleSpecifier.text.slice(2);
      const abs = join(root, "packages/better-auth/src/plugins", dir);
      if (await isDirectory(abs)) dirs.add(dir);
    }
  }
  return [...dirs].sort(compareStrings);
}

export type ExportInfo = {
  name: string;
  file: SourceInfo;
  kind: string;
};

export async function collectExports(
  absFile: string,
  root: string,
  seenFiles = new Set<string>(),
): Promise<ExportInfo[]> {
  if (seenFiles.has(absFile)) return [];
  seenFiles.add(absFile);
  const source = await getSource(absFile, root);
  const out = new Map<string, ExportInfo>();
  const localValues = new Map<string, string>();
  const importBindings = new Map<
    string,
    { moduleSpecifier: string; importedName: string }
  >();

  for (const statement of source.sf.statements) {
    if (
      ts.isImportDeclaration(statement) &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier) &&
      statement.importClause?.namedBindings &&
      ts.isNamedImports(statement.importClause.namedBindings)
    ) {
      for (const specifier of statement.importClause.namedBindings.elements) {
        importBindings.set(specifier.name.text, {
          moduleSpecifier: statement.moduleSpecifier.text,
          importedName: (specifier.propertyName ?? specifier.name).text,
        });
      }
    }
  }

  for (const statement of source.sf.statements) {
    if (
      ts.isVariableStatement(statement) &&
      ts.isVariableDeclarationList(statement.declarationList)
    ) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) {
          localValues.set(declaration.name.text, "const");
        }
      }
    } else if (
      (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) &&
      statement.name
    ) {
      localValues.set(statement.name.text, "function");
    } else if (ts.isEnumDeclaration(statement)) {
      localValues.set(statement.name.text, "enum");
    }
  }

  for (const statement of source.sf.statements) {
    if (ts.isVariableStatement(statement) && hasExportModifier(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) {
          out.set(declaration.name.text, {
            name: declaration.name.text,
            file: source,
            kind: "const",
          });
        }
      }
    } else if (
      ts.isFunctionDeclaration(statement) &&
      hasExportModifier(statement) &&
      statement.name
    ) {
      out.set(statement.name.text, {
        name: statement.name.text,
        file: source,
        kind: "function",
      });
    } else if (
      ts.isClassDeclaration(statement) &&
      hasExportModifier(statement) &&
      statement.name
    ) {
      out.set(statement.name.text, {
        name: statement.name.text,
        file: source,
        kind: "class",
      });
    } else if (ts.isEnumDeclaration(statement) && hasExportModifier(statement)) {
      out.set(statement.name.text, {
        name: statement.name.text,
        file: source,
        kind: "enum",
      });
    } else if (ts.isExportDeclaration(statement)) {
      if (statement.isTypeOnly) continue;
      if (statement.exportClause && ts.isNamedExports(statement.exportClause)) {
        for (const specifier of statement.exportClause.elements) {
          if (specifier.isTypeOnly) continue;
          const exportedName = specifier.name.text;
          const localName = (specifier.propertyName ?? specifier.name).text;
          if (
            statement.moduleSpecifier &&
            ts.isStringLiteral(statement.moduleSpecifier)
          ) {
            if (!statement.moduleSpecifier.text.startsWith(".")) {
              out.set(exportedName, {
                name: exportedName,
                file: source,
                kind: "reexport",
              });
            } else {
              const target = await resolveLocalModule(
                source.abs,
                statement.moduleSpecifier.text,
              );
              if (!target) {
                throw new Error(
                  `Unresolved export module ${statement.moduleSpecifier.text} at ${source.rel}:${lineOf(source, statement)}`,
                );
              }
              const targetExports = await collectExports(
                target,
                root,
                new Set(seenFiles),
              );
              const found = targetExports.find(
                (entry) => entry.name === localName,
              );
              if (!found) {
                throw new Error(
                  `Unresolved export ${exportedName} from ${statement.moduleSpecifier.text} at ${source.rel}:${lineOf(source, statement)}`,
                );
              }
              out.set(exportedName, { ...found, name: exportedName });
            }
          } else {
            const kind = localValues.get(localName);
            if (kind) {
              out.set(exportedName, { name: exportedName, file: source, kind });
            } else {
              const binding = importBindings.get(localName);
              if (!binding) {
                throw new Error(
                  `Unresolved local export ${localName} at ${source.rel}:${lineOf(source, statement)}`,
                );
              }
              if (!binding.moduleSpecifier.startsWith(".")) {
                out.set(exportedName, {
                  name: exportedName,
                  file: source,
                  kind: "reexport",
                });
              } else {
                const target = await resolveLocalModule(
                  source.abs,
                  binding.moduleSpecifier,
                );
                if (!target) {
                  throw new Error(
                    `Unresolved local export module ${binding.moduleSpecifier} at ${source.rel}:${lineOf(source, statement)}`,
                  );
                }
                const targetExports = await collectExports(
                  target,
                  root,
                  new Set(seenFiles),
                );
                const found = targetExports.find(
                  (entry) => entry.name === binding.importedName,
                );
                if (!found) {
                  throw new Error(
                    `Unresolved local export ${localName} from ${binding.moduleSpecifier} at ${source.rel}:${lineOf(source, statement)}`,
                  );
                }
                out.set(exportedName, { ...found, name: exportedName });
              }
            }
          }
        }
      } else if (
        statement.exportClause &&
        ts.isNamespaceExport(statement.exportClause)
      ) {
        out.set(statement.exportClause.name.text, {
          name: statement.exportClause.name.text,
          file: source,
          kind: "namespace",
        });
      } else if (
        !statement.exportClause &&
        statement.moduleSpecifier &&
        ts.isStringLiteral(statement.moduleSpecifier)
      ) {
        if (!statement.moduleSpecifier.text.startsWith(".")) {
          throw new Error(
            `Unresolved export * target ${statement.moduleSpecifier.text} at ${source.rel}:${lineOf(source, statement)}`,
          );
        }
        const target = await resolveLocalModule(
          source.abs,
          statement.moduleSpecifier.text,
        );
        if (!target) {
          throw new Error(
            `Unresolved export * target ${statement.moduleSpecifier.text} at ${source.rel}:${lineOf(source, statement)}`,
          );
        }
        const targetExports = await collectExports(
          target,
          root,
          new Set(seenFiles),
        );
        for (const entry of targetExports) {
          if (!out.has(entry.name)) out.set(entry.name, entry);
        }
      }
    }
  }
  return [...out.values()];
}

function packageExportTarget(entry: unknown): string | null {
  if (typeof entry === "string") return entry;
  if (typeof entry === "object" && entry !== null) {
    const record = entry as Record<string, unknown>;
    for (const key of ["dev-source", "import", "default", "types"]) {
      const value = record[key];
      if (typeof value === "string") return value;
      if (typeof value === "object" && value !== null) {
        const nested = packageExportTarget(value);
        if (nested) return nested;
      }
    }
  }
  return null;
}

async function buildSocialInventory(
  root: string,
  sink: RowSink,
): Promise<string[]> {
  const socialIndex = await getSource(
    join(root, "packages/core/src/social-providers/index.ts"),
    root,
  );
  const importSources = new Map<string, string>();
  for (const statement of socialIndex.sf.statements) {
    if (
      ts.isImportDeclaration(statement) &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier) &&
      statement.importClause?.namedBindings &&
      ts.isNamedImports(statement.importClause.namedBindings)
    ) {
      const target = await resolveLocalModule(
        socialIndex.abs,
        statement.moduleSpecifier.text,
      );
      if (!target) {
        throw new Error(
          `Unresolved social provider module ${statement.moduleSpecifier.text}`,
        );
      }
      for (const specifier of statement.importClause.namedBindings.elements) {
        importSources.set(specifier.name.text, target);
      }
    }
  }
  let socialObject: ts.ObjectLiteralExpression | undefined;
  for (const statement of socialIndex.sf.statements) {
    if (
      ts.isVariableStatement(statement) &&
      hasExportModifier(statement)
    ) {
      for (const declaration of statement.declarationList.declarations) {
        if (
          ts.isIdentifier(declaration.name) &&
          declaration.name.text === "socialProviders" &&
          declaration.initializer &&
          ts.isObjectLiteralExpression(unwrapExpression(declaration.initializer))
        ) {
          socialObject = unwrapExpression(
            declaration.initializer,
          ) as ts.ObjectLiteralExpression;
        }
      }
    }
  }
  if (!socialObject) {
    throw new Error("Could not find socialProviders registry");
  }
  const keys: string[] = [];
  for (const property of socialObject.properties) {
    let key: string | null = null;
    let importedName: string | null = null;
    if (ts.isShorthandPropertyAssignment(property)) {
      key = property.name.text;
      importedName = property.name.text;
    } else if (ts.isPropertyAssignment(property)) {
      key = propertyNameText(property.name);
      const value = unwrapExpression(property.initializer);
      if (ts.isIdentifier(value)) importedName = value.text;
    }
    if (!key) {
      throw new Error(
        `Unresolved social provider entry: ${normalizeText(property.getText(socialIndex.sf))}`,
      );
    }
    const sourceAbs = importedName
      ? importSources.get(importedName)
      : undefined;
    if (!sourceAbs) {
      throw new Error(`Unresolved social provider source for ${key}`);
    }
    const source = await getSource(sourceAbs, root);
    keys.push(key);
    sink({
      feature: "social",
      operation: key,
      visibility: "public",
      method: "",
      path: "",
      mode: "provider",
      source: source.rel,
      line: 1,
      activation: `socialProviders.${key}`,
      schema: sortedRecord({ provider: key }),
      publicErrors: [],
      status: "uncovered",
    });
  }
  return [...new Set(keys)].sort(compareStrings);
}

async function buildPresetInventory(
  root: string,
  sink: RowSink,
): Promise<string[]> {
  const indexSource = await getSource(
    join(root, "packages/better-auth/src/plugins/generic-oauth/providers/index.ts"),
    root,
  );
  const names: string[] = [];
  for (const statement of indexSource.sf.statements) {
    if (
      ts.isExportDeclaration(statement) &&
      !statement.isTypeOnly &&
      statement.exportClause &&
      ts.isNamedExports(statement.exportClause) &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      const target = await resolveLocalModule(
        indexSource.abs,
        statement.moduleSpecifier.text,
      );
      if (!target) {
        throw new Error(
          `Unresolved generic OAuth preset module ${statement.moduleSpecifier.text}`,
        );
      }
      const source = await getSource(target, root);
      for (const specifier of statement.exportClause.elements) {
        if (specifier.isTypeOnly) continue;
        const name = specifier.name.text;
        names.push(name);
        sink({
          feature: "generic-oauth",
          operation: name,
          visibility: "public",
          method: "",
          path: "",
          mode: "preset",
          source: source.rel,
          line: 1,
          activation: `plugins.genericOAuth.providers.${name}`,
          schema: sortedRecord({ preset: name }),
          publicErrors: [],
          status: "uncovered",
        });
      }
    }
  }
  return [...new Set(names)].sort(compareStrings);
}

type TypeDecl = {
  name: string;
  source: SourceInfo;
  node: ts.TypeNode | ts.InterfaceDeclaration;
  line: number;
  exported: boolean;
  typeParams: Set<string>;
};

type OptionTypeResolver = {
  ctx: ResolutionContext;
  localTypes: Map<string, Map<string, TypeDecl>>;
  importBindings: Map<string, Map<string, ImportBinding>>;
  exportedTypes: Map<string, TypeDecl | "external" | null>;
};

type OptionEntry = {
  path: string;
  types: Set<string>;
  line: number;
  source: SourceInfo;
};

type OptionValueEntry = {
  path: string;
  value: string;
  line: number;
  source: SourceInfo;
};

const BUILTIN_TYPE_NAMES = new Set([
  "Array",
  "ArrayLike",
  "Awaited",
  "BigInt",
  "Boolean",
  "Date",
  "Error",
  "Exclude",
  "Extract",
  "Function",
  "Headers",
  "InstanceType",
  "Iterable",
  "Map",
  "NonNullable",
  "Number",
  "Object",
  "Omit",
  "Parameters",
  "Partial",
  "Pick",
  "Promise",
  "PromiseLike",
  "Readonly",
  "ReadonlyArray",
  "Record",
  "RegExp",
  "Request",
  "Required",
  "Response",
  "ReturnType",
  "Set",
  "String",
  "Symbol",
  "Uint8Array",
  "URL",
  "URLSearchParams",
  "WeakMap",
  "WeakSet",
]);

function localTypeDeclarations(
  resolver: OptionTypeResolver,
  source: SourceInfo,
): Map<string, TypeDecl> {
  const cached = resolver.localTypes.get(source.abs);
  if (cached) return cached;
  const declarations = new Map<string, TypeDecl>();
  for (const statement of source.sf.statements) {
    if (
      ts.isTypeAliasDeclaration(statement) ||
      ts.isInterfaceDeclaration(statement)
    ) {
      const typeParams = new Set(
        (statement.typeParameters ?? []).map((param) => param.name.text),
      );
      declarations.set(statement.name.text, {
        name: statement.name.text,
        source,
        node: ts.isTypeAliasDeclaration(statement) ? statement.type : statement,
        line: lineOf(source, statement),
        exported: hasExportModifier(statement),
        typeParams,
      });
    }
  }
  resolver.localTypes.set(source.abs, declarations);
  return declarations;
}

async function findExportedType(
  resolver: OptionTypeResolver,
  absFile: string,
  name: string,
  seen = new Set<string>(),
): Promise<TypeDecl | "external" | null> {
  const cacheKey = `${absFile}#${name}`;
  const cached = resolver.exportedTypes.get(cacheKey);
  if (cached !== undefined) return cached;
  if (seen.has(cacheKey)) return null;
  const nextSeen = new Set(seen);
  nextSeen.add(cacheKey);
  const source = await getSource(absFile, resolver.ctx.root);
  const local = localTypeDeclarations(resolver, source);
  const direct = local.get(name);
  if (direct?.exported) {
    resolver.exportedTypes.set(cacheKey, direct);
    return direct;
  }
  let result: TypeDecl | "external" | null = null;
  for (const statement of source.sf.statements) {
    if (!ts.isExportDeclaration(statement)) continue;
    if (statement.exportClause && ts.isNamedExports(statement.exportClause)) {
      for (const specifier of statement.exportClause.elements) {
        if (specifier.name.text !== name) continue;
        const localName = (specifier.propertyName ?? specifier.name).text;
        if (
          statement.moduleSpecifier &&
          ts.isStringLiteral(statement.moduleSpecifier)
        ) {
          const mod = await resolveModuleForSpecifier(
            resolver.ctx,
            source,
            statement.moduleSpecifier.text,
            lineOf(source, statement),
          );
          if (mod.kind === "external") {
            result = "external";
            break;
          }
          const found = await findExportedType(
            resolver,
            mod.abs,
            localName,
            nextSeen,
          );
          if (!found) {
            throw new Error(
              `Unresolved option type export ${name} from ${statement.moduleSpecifier.text} at ${source.rel}:${lineOf(source, statement)}`,
            );
          }
          result = found;
          break;
        }
        const localDecl = local.get(localName);
        if (localDecl) {
          result = localDecl;
          break;
        }
        const binding = importBindingsFor(source).get(localName);
        if (binding) {
          const mod = await resolveModuleForSpecifier(
            resolver.ctx,
            source,
            binding.moduleSpecifier,
            binding.line,
          );
          if (mod.kind === "external") {
            result = "external";
            break;
          }
          const found = await findExportedType(
            resolver,
            mod.abs,
            binding.importedName,
            nextSeen,
          );
          if (!found) {
            throw new Error(
              `Unresolved option type export ${name} from ${binding.moduleSpecifier} at ${source.rel}:${lineOf(source, statement)}`,
            );
          }
          result = found;
          break;
        }
      }
      if (result) break;
    } else if (
      !statement.exportClause &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      const mod = await resolveModuleForSpecifier(
        resolver.ctx,
        source,
        statement.moduleSpecifier.text,
        lineOf(source, statement),
      );
      if (mod.kind === "external") continue;
      const found = await findExportedType(
        resolver,
        mod.abs,
        name,
        nextSeen,
      );
      if (found) {
        result = found;
        break;
      }
    }
  }
  resolver.exportedTypes.set(cacheKey, result);
  return result;
}

async function resolveOptionTypeReference(
  resolver: OptionTypeResolver,
  source: SourceInfo,
  typeName: ts.EntityName,
  line: number,
  typeParams: Set<string>,
): Promise<TypeDecl | "external" | "type-param"> {
  if (ts.isQualifiedName(typeName)) {
    const leftText = typeName.left.getText(source.sf);
    const rootName = leftText.split(".")[0] ?? leftText;
    if (typeParams.has(rootName)) return "type-param";
    const binding = importBindingsFor(source).get(rootName);
    if (binding?.namespace) {
      const mod = await resolveModuleForSpecifier(
        resolver.ctx,
        source,
        binding.moduleSpecifier,
        binding.line,
      );
      if (mod.kind === "external") return "external";
      const rightName = typeName.right.text;
      const found = await findExportedType(resolver, mod.abs, rightName, new Set());
      if (!found) {
        throw new Error(
          `Unresolved option type reference ${typeName.getText(source.sf)} at ${source.rel}:${line}`,
        );
      }
      return found;
    }
    throw new Error(
      `Unresolved option type reference ${typeName.getText(source.sf)} at ${source.rel}:${line}`,
    );
  }
  const name = typeName.text;
  if (typeParams.has(name)) return "type-param";
  const local = localTypeDeclarations(resolver, source).get(name);
  if (local) return local;
  const binding = importBindingsFor(source).get(name);
  if (binding) {
    if (binding.namespace) {
      throw new Error(
        `Unresolved option type reference ${name} at ${source.rel}:${line}`,
      );
    }
    const mod = await resolveModuleForSpecifier(
      resolver.ctx,
      source,
      binding.moduleSpecifier,
      binding.line,
    );
    if (mod.kind === "external") return "external";
    const found = await findExportedType(
      resolver,
      mod.abs,
      binding.importedName,
      new Set(),
    );
    if (!found) {
      throw new Error(
        `Unresolved option type reference ${name} imported from ${binding.moduleSpecifier} at ${source.rel}:${line}`,
      );
    }
    return found;
  }
  if (BUILTIN_TYPE_NAMES.has(name)) return "external";
  throw new Error(
    `Unresolved option type reference ${name} at ${source.rel}:${line}`,
  );
}

async function extractStringLiterals(
  source: SourceInfo,
  typeNode: ts.TypeNode | undefined,
  resolver: OptionTypeResolver,
  typeParams: Set<string>,
  seen = new Set<string>(),
): Promise<string[] | null> {
  if (!typeNode) return null;
  const node = unwrapType(typeNode);
  if (ts.isLiteralTypeNode(node)) {
    if (ts.isStringLiteral(node.literal)) return [node.literal.text];
    return null;
  }
  if (
    node.kind === ts.SyntaxKind.UndefinedKeyword ||
    node.kind === ts.SyntaxKind.NullKeyword
  ) {
    return null;
  }
  if (ts.isUnionTypeNode(node)) {
    const values: string[] = [];
    for (const member of node.types) {
      const unwrapped = unwrapType(member);
      if (
        unwrapped.kind === ts.SyntaxKind.UndefinedKeyword ||
        unwrapped.kind === ts.SyntaxKind.NullKeyword
      ) {
        continue;
      }
      const extracted = await extractStringLiterals(
        source,
        unwrapped,
        resolver,
        typeParams,
        seen,
      );
      if (extracted === null) return null;
      values.push(...extracted);
    }
    return values;
  }
  if (ts.isTypeReferenceNode(node)) {
    const resolved = await resolveOptionTypeReference(
      resolver,
      source,
      node.typeName,
      lineOf(source, node),
      typeParams,
    );
    if (resolved === "external" || resolved === "type-param") return null;
    if (ts.isInterfaceDeclaration(resolved.node)) return null;
    const key = `${resolved.source.abs}#${resolved.name}`;
    if (seen.has(key)) return null;
    return extractStringLiterals(
      resolved.source,
      resolved.node,
      resolver,
      new Set([...typeParams, ...resolved.typeParams]),
      new Set([...seen, key]),
    );
  }
  return null;
}

type WalkOptionState = {
  resolver: OptionTypeResolver;
  source: SourceInfo;
  path: string;
  seen: Set<string>;
  typeParams: Set<string>;
  entries: Map<string, OptionEntry>;
  values: Map<string, OptionValueEntry>;
};

async function walkOptionType(
  options: WalkOptionState & { typeNode: ts.TypeNode | undefined },
): Promise<void> {
  const { source, typeNode, resolver } = options;
  if (!typeNode) return;
  const node = unwrapType(typeNode);
  if (ts.isUnionTypeNode(node)) {
    for (const member of node.types) {
      const unwrapped = unwrapType(member);
      if (
        unwrapped.kind === ts.SyntaxKind.UndefinedKeyword ||
        unwrapped.kind === ts.SyntaxKind.NullKeyword
      ) {
        continue;
      }
      await walkOptionType({ ...options, typeNode: unwrapped });
    }
    return;
  }
  if (ts.isIntersectionTypeNode(node)) {
    for (const member of node.types) {
      await walkOptionType({ ...options, typeNode: member });
    }
    return;
  }
  if (ts.isTypeReferenceNode(node)) {
    const resolved = await resolveOptionTypeReference(
      resolver,
      source,
      node.typeName,
      lineOf(source, node),
      options.typeParams,
    );
    if (resolved === "external" || resolved === "type-param") return;
    const key = `${resolved.source.abs}#${resolved.name}`;
    if (options.seen.has(key)) return;
    const seen = new Set(options.seen);
    seen.add(key);
    const typeParams = new Set([
      ...options.typeParams,
      ...resolved.typeParams,
    ]);
    if (ts.isInterfaceDeclaration(resolved.node)) {
      await walkOptionMembers({
        ...options,
        source: resolved.source,
        members: resolved.node.members,
        seen,
        typeParams,
      });
    } else {
      await walkOptionType({
        ...options,
        source: resolved.source,
        typeNode: resolved.node,
        seen,
        typeParams,
      });
    }
    return;
  }
  if (ts.isTypeLiteralNode(node)) {
    await walkOptionMembers({ ...options, members: node.members });
  }
}

async function walkOptionMembers(
  options: WalkOptionState & { members: ts.NodeArray<ts.TypeElement> },
): Promise<void> {
  const {
    resolver,
    source,
    members,
    path,
    seen,
    typeParams,
    entries,
    values,
  } = options;
  for (const member of members) {
    if (!ts.isPropertySignature(member) || !member.name) continue;
    const key = propertyNameText(member.name);
    if (!key) continue;
    const propPath = path ? `${path}.${key}` : key;
    const typeText = member.type ? printNodeText(source, member.type) : "";
    const line = lineOf(source, member);
    const existing = entries.get(propPath);
    if (existing) {
      if (typeText) existing.types.add(typeText);
    } else {
      entries.set(propPath, {
        path: propPath,
        types: new Set(typeText ? [typeText] : []),
        line,
        source,
      });
    }
    const allowed = await extractStringLiterals(
      source,
      member.type,
      resolver,
      typeParams,
      new Set(),
    );
    if (allowed) {
      for (const value of [...new Set(allowed)].sort(compareStrings)) {
        const valuePath = `${propPath}=${value}`;
        if (!values.has(valuePath)) {
          values.set(valuePath, { path: propPath, value, line, source });
        }
      }
    }
    if (member.type) {
      await walkOptionType({
        resolver,
        source,
        typeNode: member.type,
        path: propPath,
        seen,
        typeParams,
        entries,
        values,
      });
    }
  }
}

export async function collectOptionRows(root: string): Promise<InventoryRow[]> {
  const resolver: OptionTypeResolver = {
    ctx: createResolutionContext(root),
    localTypes: new Map(),
    importBindings: new Map(),
    exportedTypes: new Map(),
  };
  const source = await getSource(
    join(root, "packages/core/src/types/init-options.ts"),
    root,
  );
  const local = localTypeDeclarations(resolver, source);
  const rootDecl = local.get("BetterAuthOptions");
  if (!rootDecl) throw new Error("Could not find BetterAuthOptions type");
  const entries = new Map<string, OptionEntry>();
  const values = new Map<string, OptionValueEntry>();
  if (ts.isInterfaceDeclaration(rootDecl.node)) {
    await walkOptionMembers({
      resolver,
      source,
      members: rootDecl.node.members,
      path: "",
      seen: new Set(),
      typeParams: rootDecl.typeParams,
      entries,
      values,
    });
  } else {
    await walkOptionType({
      resolver,
      source,
      typeNode: rootDecl.node,
      path: "",
      seen: new Set(),
      typeParams: rootDecl.typeParams,
      entries,
      values,
    });
  }

  const rows: InventoryRow[] = [];
  for (const entry of [...entries.values()].sort((a, b) =>
    compareStrings(a.path, b.path),
  )) {
    rows.push({
      feature: "core",
      operation: `options.${entry.path}`,
      visibility: "public",
      method: "",
      path: "",
      mode: "option",
      source: entry.source.rel,
      line: entry.line,
      activation: `options.${entry.path}`,
      schema: sortedRecord({
        type: [...entry.types].sort(compareStrings).join(" | "),
      }),
      publicErrors: [],
      status: "uncovered",
    });
  }
  for (const entry of [...values.values()].sort((a, b) =>
    compareStrings(a.path + a.value, b.path + b.value),
  )) {
    rows.push({
      feature: "core",
      operation: `options.${entry.path}=${entry.value}`,
      visibility: "public",
      method: "",
      path: "",
      mode: "allowed-value",
      source: entry.source.rel,
      line: entry.line,
      activation: `options.${entry.path}=${entry.value}`,
      schema: sortedRecord({ value: entry.value }),
      publicErrors: [],
      status: "uncovered",
    });
  }

  for (const [name, alias] of [...local.entries()].sort((a, b) =>
    compareStrings(a[0], b[0]),
  )) {
    if (ts.isInterfaceDeclaration(alias.node)) continue;
    const allowed = await extractStringLiterals(
      alias.source,
      alias.node,
      resolver,
      alias.typeParams,
      new Set([`${alias.source.abs}#${name}`]),
    );
    if (!allowed || allowed.length === 0) continue;
    for (const value of [...new Set(allowed)].sort(compareStrings)) {
      rows.push({
        feature: "core",
        operation: `${name}=${value}`,
        visibility: "public",
        method: "",
        path: "",
        mode: "allowed-value",
        source: alias.source.rel,
        line: alias.line,
        activation: `type:${name}=${value}`,
        schema: sortedRecord({ type: name, value }),
        publicErrors: [],
        status: "uncovered",
      });
    }
  }
  return rows;
}

function testTitles(source: SourceInfo): string[] {
  const titles: string[] = [];
  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      let matched = false;
      if (
        ts.isIdentifier(callee) &&
        (callee.text === "it" || callee.text === "test")
      ) {
        matched = true;
      } else if (
        ts.isCallExpression(callee) &&
        ts.isPropertyAccessExpression(callee.expression) &&
        ts.isIdentifier(callee.expression.expression) &&
        (callee.expression.expression.text === "it" ||
          callee.expression.expression.text === "test") &&
        callee.expression.name.text === "each"
      ) {
        matched = true;
      } else if (
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        (callee.expression.text === "it" || callee.expression.text === "test") &&
        (callee.name.text === "skip" || callee.name.text === "only")
      ) {
        matched = true;
      }
      if (matched) {
        const title = stringLiteralValue(node.arguments[0]);
        if (title !== null) titles.push(title);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source.sf);
  return titles;
}

export async function collectSecurityTestRows(
  root: string,
): Promise<InventoryRow[]> {
  const rows: InventoryRow[] = [];
  for (const required of REQUIRED_SECURITY_TESTS) {
    const abs = join(root, required.path);
    if (!(await isFile(abs))) {
      throw new Error(
        `Required checkpoint security test missing: ${required.path} (${required.checkpoint})`,
      );
    }
    const source = await getSource(abs, root);
    rows.push({
      feature: "security",
      operation: source.rel.replace(/^packages\//, ""),
      visibility: "public",
      method: "",
      path: "",
      mode: "security-test",
      source: source.rel,
      line: 1,
      activation: "security-suite",
      schema: sortedRecord({ tests: testTitles(source).join(" | ") }),
      publicErrors: [],
      status: "uncovered",
    });
  }
  return rows;
}

function findServerOnlyNames(node: ts.Node): string[] | null {
  if (
    ts.isVariableDeclaration(node) &&
    ts.isIdentifier(node.name) &&
    node.name.text === "SERVER_ONLY_ENDPOINTS" &&
    node.initializer &&
    ts.isArrayLiteralExpression(unwrapExpression(node.initializer))
  ) {
    const array = unwrapExpression(
      node.initializer,
    ) as ts.ArrayLiteralExpression;
    const values: string[] = [];
    for (const element of array.elements) {
      const value = stringLiteralValue(element);
      if (value !== null) values.push(value);
    }
    return values;
  }
  for (const child of node.getChildren()) {
    const found = findServerOnlyNames(child);
    if (found) return found;
  }
  return null;
}

async function validateServerOnlyList(
  root: string,
  rows: readonly InventoryRow[],
): Promise<void> {
  const source = await getSource(
    join(root, "packages/better-auth/src/api/server-only-endpoints.test.ts"),
    root,
  );
  const names = findServerOnlyNames(source.sf);
  if (!names || names.length === 0) {
    throw new Error("Could not read SERVER_ONLY_ENDPOINTS from upstream test");
  }
  for (const name of names) {
    const matching = rows.filter((row) => row.operation === name);
    if (matching.length === 0) {
      throw new Error(
        `Server-only operation ${name} from upstream security test is missing from inventory`,
      );
    }
    if (!matching.some((row) => row.visibility === "server-only")) {
      throw new Error(
        `Operation ${name} from upstream security test is not server-only in inventory`,
      );
    }
  }
}

function rowKey(row: InventoryRow): string {
  return [row.feature, row.operation, row.visibility, row.method, row.path, row.mode].join(
    "\u0000",
  );
}

function rowDisplay(row: InventoryRow): string {
  return `feature=${row.feature} operation=${row.operation} visibility=${row.visibility} method=${row.method} path=${row.path} mode=${row.mode}`;
}

type CoverageMatrixRow = {
  feature: string;
  operation: string;
  visibility: string;
  method: string;
  path: string;
  mode: string;
  status: InventoryStatus;
};

type CoverageMatrix = { rows: CoverageMatrixRow[] };

let coverageStatusesPromise: Promise<Map<string, InventoryStatus>> | null = null;

function loadCoverageStatuses(): Promise<Map<string, InventoryStatus>> {
  coverageStatusesPromise ??= (async () => {
    const text = await readFile(
      join(COMPAT_ROOT, "contracts/coverage-matrix.json"),
      "utf8",
    );
    const matrix = JSON.parse(text) as CoverageMatrix;
    const statuses = new Map<string, InventoryStatus>();
    for (const row of matrix.rows) {
      statuses.set(
        [
          row.feature,
          row.operation,
          row.visibility,
          row.method,
          row.path,
          row.mode,
        ].join("\u0000"),
        row.status,
      );
    }
    return statuses;
  })();
  return coverageStatusesPromise;
}

export async function inventory(root: string): Promise<Inventory> {
  const pinned = await pin(root);
  validatePin(pinned);
  const cloneRoot = await realpath(resolve(COMPAT_ROOT, root));
  sourceCache.clear();

  const rows: InventoryRow[] = [];
  const sink: RowSink = (row) => {
    rows.push(row);
  };
  const paths = new Set<string>();
  const http = new Set<string>();
  const errorContext = createErrorScanContext(cloneRoot);

  await scanCoreEndpoints({
    root: cloneRoot,
    sink,
    paths,
    http,
    errorContext,
  });

  const pluginDirs = await pluginModuleDirs(cloneRoot);
  const pluginSources: SourceInfo[] = [];
  for (const dir of pluginDirs) {
    const directory = join(
      cloneRoot,
      "packages/better-auth/src/plugins",
      dir,
    );
    const sources = await listSourceFiles(cloneRoot, directory, false);
    pluginSources.push(...sources);
    const exports = await collectExports(
      join(directory, "index.ts"),
      cloneRoot,
    );
    for (const entry of [...exports].sort((a, b) =>
      compareStrings(a.name, b.name),
    )) {
      sink({
        feature: dir,
        operation: entry.name,
        visibility: "public",
        method: "",
        path: "",
        mode: "plugin-export",
        source: entry.file.rel,
        line: 1,
        activation: `plugins.${dir}.${entry.name}`,
        schema: sortedRecord({ export: entry.kind }),
        publicErrors: [],
        status: "uncovered",
      });
    }
  }

  const clientIndex = await getSource(
    join(cloneRoot, "packages/better-auth/src/client/plugins/index.ts"),
    cloneRoot,
  );
  for (const statement of clientIndex.sf.statements) {
    if (
      !ts.isExportDeclaration(statement) ||
      statement.isTypeOnly ||
      statement.exportClause ||
      !statement.moduleSpecifier ||
      !ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      continue;
    }
    const target = await resolveLocalModule(
      clientIndex.abs,
      statement.moduleSpecifier.text,
    );
    if (!target) continue;
    const match = statement.moduleSpecifier.text.match(
      /^\.\.\/\.\.\/plugins\/([^/]+)\//,
    );
    const feature = match?.[1] ?? "client";
    const exports = await collectExports(target, cloneRoot);
    for (const entry of [...exports].sort((a, b) =>
      compareStrings(a.name, b.name),
    )) {
      sink({
        feature,
        operation: entry.name,
        visibility: "client",
        method: "",
        path: "",
        mode: "client-plugin-export",
        source: entry.file.rel,
        line: 1,
        activation: `plugins.${feature}.client.${entry.name}`,
        schema: sortedRecord({ export: entry.kind }),
        publicErrors: [],
        status: "uncovered",
      });
    }
  }

  const companionSources: SourceInfo[] = [];
  for (const pkg of COMPANION_PACKAGES) {
    const packageDir = join(cloneRoot, "packages", pkg);
    if (!(await isDirectory(packageDir))) {
      throw new Error(`Companion package ${pkg} is missing`);
    }
    const manifestText = await readFile(join(packageDir, "package.json"), "utf8");
    const manifest: unknown = JSON.parse(manifestText);
    const manifestName =
      typeof manifest === "object" &&
      manifest !== null &&
      "name" in manifest &&
      typeof manifest.name === "string"
        ? manifest.name
        : pkg;
    sink({
      feature: pkg,
      operation: "package",
      visibility: "public",
      method: "",
      path: "",
      mode: "package",
      source: `packages/${pkg}/package.json`,
      line: 1,
      activation: `package:${pkg}`,
      schema: sortedRecord({ name: manifestName }),
      publicErrors: [],
      status: "uncovered",
    });
    const manifestExports =
      typeof manifest === "object" &&
      manifest !== null &&
      "exports" in manifest &&
      typeof manifest.exports === "object" &&
      manifest.exports !== null
        ? (manifest.exports as Record<string, unknown>)
        : null;
    const exportEntries = manifestExports
      ? Object.keys(manifestExports)
          .sort(compareStrings)
          .map((subpath) => ({
            subpath,
            target: packageExportTarget(manifestExports[subpath]),
          }))
      : [{ subpath: ".", target: "./src/index.ts" }];
    if (exportEntries.length === 0) {
      throw new Error(`Companion package ${pkg} declares no exports`);
    }
    for (const { subpath, target } of exportEntries) {
      if (!target) {
        throw new Error(
          `Unresolved companion export ${pkg} ${subpath}: missing dev-source target`,
        );
      }
      const exportSource = resolve(packageDir, target);
      if (!(await isFile(exportSource))) {
        throw new Error(
          `Unresolved companion export ${pkg} ${subpath}: ${target}`,
        );
      }
      sink({
        feature: pkg,
        operation: subpath,
        visibility: "public",
        method: "",
        path: subpath === "." ? "" : subpath,
        mode: "package-subpath",
        source: relativeSource(cloneRoot, exportSource),
        line: 1,
        activation: `package:${pkg}${subpath === "." ? "" : `@${subpath}`}`,
        schema: sortedRecord({ target }),
        publicErrors: [],
        status: "uncovered",
      });
      const exports = await collectExports(exportSource, cloneRoot);
      for (const entry of [...exports].sort((a, b) =>
        compareStrings(a.name, b.name),
      )) {
        sink({
          feature: pkg,
          operation: entry.name,
          visibility: "public",
          method: "",
          path: subpath === "." ? "" : subpath,
          mode: "package-export",
          source: entry.file.rel,
          line: 1,
          activation: `package:${pkg}${subpath === "." ? "" : `@${subpath}`}.${entry.name}`,
          schema: sortedRecord({ export: entry.kind, subpath }),
          publicErrors: [],
          status: "uncovered",
        });
      }
    }
    const sources = await listSourceFiles(
      cloneRoot,
      join(packageDir, "src"),
      false,
    );
    companionSources.push(...sources);
  }

  const allEndpointSources = [...pluginSources, ...companionSources];
  const sourceMap = new Map<string, SourceInfo>();
  for (const source of allEndpointSources) {
    sourceMap.set(source.rel, source);
  }
  validateReviewedSources(sourceMap);

  const matchedRules = new Set<string>();
  const matchedConditionals = new Set<string>();
  for (const dir of pluginDirs) {
    for (const source of pluginSources) {
      if (!source.rel.startsWith(`packages/better-auth/src/plugins/${dir}/`)) {
        continue;
      }
      await scanEndpointSource({
        source,
        feature: dir,
        defaultActivation: `plugin:${dir}`,
        sink,
        matchedRules,
        matchedConditionals,
        errorContext,
      });
    }
  }
  for (const pkg of COMPANION_PACKAGES) {
    for (const source of companionSources) {
      if (!source.rel.startsWith(`packages/${pkg}/src/`)) continue;
      await scanEndpointSource({
        source,
        feature: pkg,
        defaultActivation: `package:${pkg}`,
        sink,
        matchedRules,
        matchedConditionals,
        errorContext,
      });
    }
  }
  for (const rule of REVIEWED_ENDPOINTS) {
    if (!matchedRules.has(rule.id)) {
      throw new Error(`Reviewed endpoint rule ${rule.id} did not match any call`);
    }
  }
  for (const rule of CONDITIONAL_ACTIVATIONS) {
    if (!matchedConditionals.has(rule.id)) {
      throw new Error(
        `Conditional activation rule ${rule.id} did not match any endpoint`,
      );
    }
  }

  const social = await buildSocialInventory(cloneRoot, sink);
  const presets = await buildPresetInventory(cloneRoot, sink);
  for (const row of await collectOptionRows(cloneRoot)) sink(row);
  for (const row of await collectSecurityTestRows(cloneRoot)) sink(row);

  const seenKeys = new Map<string, InventoryRow>();
  for (const row of rows) {
    const key = rowKey(row);
    const previous = seenKeys.get(key);
    if (previous) {
      throw new Error(
        `Duplicate inventory key ${rowDisplay(row)} (sources ${previous.source}:${previous.line} and ${row.source}:${row.line})`,
      );
    }
    seenKeys.set(key, row);
  }
  await validateServerOnlyList(cloneRoot, rows);

  rows.sort((a, b) => compareStrings(rowKey(a), rowKey(b)));
  const coverageStatuses = await loadCoverageStatuses();
  for (const row of rows) {
    row.status = coverageStatuses.get(rowKey(row)) ?? "uncovered";
  }
  return {
    version: pinned.version,
    commit: pinned.commit,
    paths: [...paths].sort(compareStrings),
    http: [...http].sort(compareStrings),
    social,
    presets,
    rows,
  };
}

export function diffInventory(saved: Inventory, actual: Inventory): string[] {
  const lines: string[] = [];
  for (const field of ["version", "commit"] as const) {
    if (saved[field] !== actual[field]) {
      lines.push(
        `changed ${field} saved=${saved[field]} actual=${actual[field]}`,
      );
    }
  }
  for (const field of ["paths", "http", "social", "presets"] as const) {
    const savedSet = new Set(saved[field]);
    const actualSet = new Set(actual[field]);
    for (const value of [...savedSet].sort(compareStrings)) {
      if (!actualSet.has(value)) lines.push(`removed ${field} ${value}`);
    }
    for (const value of [...actualSet].sort(compareStrings)) {
      if (!savedSet.has(value)) lines.push(`added ${field} ${value}`);
    }
  }
  const savedRows = new Map<string, InventoryRow>();
  for (const row of saved.rows) savedRows.set(rowKey(row), row);
  const actualRows = new Map<string, InventoryRow>();
  for (const row of actual.rows) actualRows.set(rowKey(row), row);
  const keys = new Set([...savedRows.keys(), ...actualRows.keys()]);
  for (const key of [...keys].sort(compareStrings)) {
    const savedRow = savedRows.get(key);
    const actualRow = actualRows.get(key);
    if (!savedRow && actualRow) {
      lines.push(`added ${rowDisplay(actualRow)}`);
      continue;
    }
    if (savedRow && !actualRow) {
      lines.push(`removed ${rowDisplay(savedRow)}`);
      continue;
    }
    if (!savedRow || !actualRow) continue;
    const changed: string[] = [];
    const fields: ReadonlyArray<keyof InventoryRow> = [
      "source",
      "line",
      "activation",
      "schema",
      "publicErrors",
      "status",
    ];
    for (const field of fields) {
      if (
        JSON.stringify(savedRow[field]) !== JSON.stringify(actualRow[field])
      ) {
        changed.push(field);
      }
    }
    if (changed.length > 0) {
      lines.push(`changed ${rowDisplay(actualRow)} (${changed.join(", ")})`);
    }
  }
  return lines;
}
