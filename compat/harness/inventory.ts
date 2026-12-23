import { readdir, readFile, realpath, stat } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { pin, validatePin } from "./reference.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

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
  status: "uncovered";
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

const SECURITY_TEST_PATTERN =
  /(security|server-only|origin|csrf|rate-limit|trusted-origin|session-refresh|revoke|refresh-access-token|metadata-refresh).*\.test\.ts$/;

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

function collectPublicErrors(source: SourceInfo, root: ts.Node): string[] {
  const errors = new Set<string>();
  const addErrorReference = (expression: ts.Expression): boolean => {
    const value = unwrapExpression(expression);
    if (ts.isPropertyAccessExpression(value)) {
      const objectText = normalizeText(value.expression.getText(source.sf));
      if (
        objectText === "BASE_ERROR_CODES" ||
        objectText.endsWith("_ERROR_CODES")
      ) {
        errors.add(value.name.text);
        return true;
      }
    }
    return false;
  };
  const addErrorBody = (body: ts.Expression): boolean => {
    if (addErrorReference(body)) return true;
    const value = unwrapExpression(body);
    if (!ts.isObjectLiteralExpression(value)) return false;
    const properties = resolveObjectProperties(source.sf, value);
    const code = properties.get("code");
    if (!code) return false;
    if (addErrorReference(code)) return true;
    const literal = stringLiteralValue(code);
    if (literal !== null) errors.add(literal);
    return true;
  };

  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node)) {
      const callee = unwrapExpression(node.expression);
      const calleeText = normalizeText(callee.getText(source.sf));
      if (calleeText === "APIError.from" || calleeText === "APIError.fromStatus") {
        const body = node.arguments[1];
        if (body) {
          addErrorBody(body);
        } else {
          const status = stringLiteralValue(node.arguments[0]);
          if (status !== null) errors.add(status);
        }
      } else if (
        ts.isPropertyAccessExpression(callee) &&
        callee.name.text === "error" &&
        ts.isIdentifier(callee.expression) &&
        callee.expression.text === "ctx"
      ) {
        const literal = stringLiteralValue(node.arguments[0]);
        if (literal !== null) errors.add(literal);
      }
    } else if (ts.isNewExpression(node)) {
      const calleeText = normalizeText(node.expression.getText(source.sf));
      if (calleeText === "APIError") {
        const body = node.arguments?.[1];
        if (body) {
          if (!addErrorBody(body)) {
            const status = stringLiteralValue(node.arguments?.[0]);
            if (status !== null) errors.add(status);
          }
        } else {
          const status = stringLiteralValue(node.arguments?.[0]);
          if (status !== null) errors.add(status);
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(root);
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

function addEndpointRows(options: {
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
}): void {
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
  } = options;
  const schema = endpointSchema(source, optionsArg);
  const publicErrors = collectPublicErrors(source, call);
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

function scanEndpointSource(options: {
  source: SourceInfo;
  feature: string;
  defaultActivation: string;
  sink: RowSink;
  matchedRules: Set<string>;
  matchedConditionals: Set<string>;
}): void {
  const {
    source,
    feature,
    defaultActivation,
    sink,
    matchedRules,
    matchedConditionals,
  } = options;
  const fileRules = REVIEWED_ENDPOINTS.filter((rule) => rule.file === source.rel);
  const conditionalRules = CONDITIONAL_ACTIVATIONS.filter(
    (rule) => rule.sourceFile === source.rel,
  );

  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node)) {
      const shape = endpointCallShape(node);
      if (shape) {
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
          return;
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
            addEndpointRows({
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
            });
          }
          return;
        }

        const methods = resolveMethods(source, shape.optionsArg);
        const visibility = endpointVisibility(source, shape, literalPath);
        const activation =
          conditionalActivationFor(
            conditionalRules,
            resolvedOperation,
            matchedConditionals,
          ) ?? defaultActivation;
        addEndpointRows({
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
        });
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source.sf);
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
}): Promise<void> {
  const { root, sink, paths, http } = options;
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
      addEndpointRows({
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

type ExportInfo = {
  name: string;
  file: SourceInfo;
  kind: string;
};

async function collectExports(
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
                  `Unresolved export module ${statement.moduleSpecifier.text} in ${source.rel}`,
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
                  `Unresolved export ${exportedName} from ${statement.moduleSpecifier.text} in ${source.rel}`,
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
                  `Unresolved local export ${localName} in ${source.rel}`,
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
                    `Unresolved local export module ${binding.moduleSpecifier} in ${source.rel}`,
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
                    `Unresolved local export ${localName} from ${binding.moduleSpecifier} in ${source.rel}`,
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
        const target = await resolveLocalModule(
          source.abs,
          statement.moduleSpecifier.text,
        );
        if (!target) continue;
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

type OptionEntry = {
  path: string;
  type: string;
  line: number;
};

type OptionValueEntry = {
  path: string;
  value: string;
  line: number;
};

type OptionWalker = {
  aliases: Map<string, { node: ts.TypeNode; line: number }>;
  interfaces: Map<string, { node: ts.InterfaceDeclaration; line: number }>;
};

function extractStringLiterals(
  source: SourceInfo,
  typeNode: ts.TypeNode | undefined,
  walker: OptionWalker,
  seen = new Set<string>(),
): string[] | null {
  if (!typeNode) return null;
  const node = unwrapType(typeNode);
  if (ts.isLiteralTypeNode(node)) {
    if (ts.isStringLiteral(node.literal)) return [node.literal.text];
    return null;
  }
  if (node.kind === ts.SyntaxKind.UndefinedKeyword || node.kind === ts.SyntaxKind.NullKeyword) {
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
      const extracted = extractStringLiterals(source, unwrapped, walker, seen);
      if (extracted === null) return null;
      values.push(...extracted);
    }
    return values;
  }
  if (ts.isTypeReferenceNode(node)) {
    const name = node.typeName.getText(source.sf);
    if (walker.aliases.has(name) && !seen.has(name)) {
      const alias = walker.aliases.get(name);
      if (!alias) return null;
      return extractStringLiterals(
        source,
        alias.node,
        walker,
        new Set([...seen, name]),
      );
    }
    return null;
  }
  return null;
}

function walkOptionType(options: {
  source: SourceInfo;
  typeNode: ts.TypeNode | undefined;
  path: string;
  walker: OptionWalker;
  seen: Set<string>;
  entries: Map<string, OptionEntry>;
  values: Map<string, OptionValueEntry>;
}): void {
  const { source, typeNode, walker, seen } = options;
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
      walkOptionType({ ...options, typeNode: unwrapped });
    }
    return;
  }
  if (ts.isIntersectionTypeNode(node)) {
    for (const member of node.types) {
      walkOptionType({ ...options, typeNode: member });
    }
    return;
  }
  if (ts.isTypeReferenceNode(node)) {
    const name = node.typeName.getText(source.sf);
    if (walker.aliases.has(name) && !seen.has(`T:${name}`)) {
      const alias = walker.aliases.get(name);
      if (!alias) return;
      walkOptionType({
        ...options,
        typeNode: alias.node,
        seen: new Set([...seen, `T:${name}`]),
      });
    } else if (walker.interfaces.has(name) && !seen.has(`I:${name}`)) {
      const iface = walker.interfaces.get(name);
      if (!iface) return;
      walkOptionMembers({
        ...options,
        members: iface.node.members,
        seen: new Set([...seen, `I:${name}`]),
      });
    }
    return;
  }
  if (ts.isTypeLiteralNode(node)) {
    walkOptionMembers({ ...options, members: node.members });
  }
}

function walkOptionMembers(options: {
  source: SourceInfo;
  members: ts.NodeArray<ts.TypeElement>;
  path: string;
  walker: OptionWalker;
  seen: Set<string>;
  entries: Map<string, OptionEntry>;
  values: Map<string, OptionValueEntry>;
}): void {
  const { source, members, path, walker, seen, entries, values } = options;
  for (const member of members) {
    if (!ts.isPropertySignature(member) || !member.name) continue;
    const key = propertyNameText(member.name);
    if (!key) continue;
    const propPath = path ? `${path}.${key}` : key;
    const typeText = member.type ? printNodeText(source, member.type) : "";
    const line = lineOf(source, member);
    const existing = entries.get(propPath);
    if (existing) {
      const types = new Set(
        existing.type
          .split(" | ")
          .map((part) => part.trim())
          .filter((part) => part.length > 0),
      );
      if (typeText) types.add(typeText);
      entries.set(propPath, {
        path: propPath,
        type: [...types].sort(compareStrings).join(" | "),
        line: existing.line,
      });
    } else {
      entries.set(propPath, { path: propPath, type: typeText, line });
    }
    const allowed = extractStringLiterals(
      source,
      member.type,
      walker,
      new Set(),
    );
    if (allowed) {
      for (const value of [...new Set(allowed)].sort(compareStrings)) {
        const valuePath = `${propPath}=${value}`;
        if (!values.has(valuePath)) {
          values.set(valuePath, { path: propPath, value, line });
        }
      }
    }
    if (member.type) {
      walkOptionType({
        source,
        typeNode: member.type,
        path: propPath,
        walker,
        seen,
        entries,
        values,
      });
    }
  }
}

async function buildOptionInventory(
  root: string,
  sink: RowSink,
): Promise<void> {
  const source = await getSource(
    join(root, "packages/core/src/types/init-options.ts"),
    root,
  );
  const walker: OptionWalker = {
    aliases: new Map(),
    interfaces: new Map(),
  };
  for (const statement of source.sf.statements) {
    if (ts.isTypeAliasDeclaration(statement)) {
      walker.aliases.set(statement.name.text, {
        node: statement.type,
        line: lineOf(source, statement),
      });
    } else if (ts.isInterfaceDeclaration(statement)) {
      walker.interfaces.set(statement.name.text, {
        node: statement,
        line: lineOf(source, statement),
      });
    }
  }
  const rootType = walker.aliases.get("BetterAuthOptions")?.node;
  if (!rootType) throw new Error("Could not find BetterAuthOptions type");
  const entries = new Map<string, OptionEntry>();
  const values = new Map<string, OptionValueEntry>();
  walkOptionType({
    source,
    typeNode: rootType,
    path: "",
    walker,
    seen: new Set(),
    entries,
    values,
  });

  for (const entry of [...entries.values()].sort((a, b) =>
    compareStrings(a.path, b.path),
  )) {
    sink({
      feature: "core",
      operation: `options.${entry.path}`,
      visibility: "public",
      method: "",
      path: "",
      mode: "option",
      source: source.rel,
      line: entry.line,
      activation: `options.${entry.path}`,
      schema: sortedRecord({ type: entry.type }),
      publicErrors: [],
      status: "uncovered",
    });
  }
  for (const entry of [...values.values()].sort((a, b) =>
    compareStrings(a.path + a.value, b.path + b.value),
  )) {
    sink({
      feature: "core",
      operation: `options.${entry.path}=${entry.value}`,
      visibility: "public",
      method: "",
      path: "",
      mode: "allowed-value",
      source: source.rel,
      line: entry.line,
      activation: `options.${entry.path}=${entry.value}`,
      schema: sortedRecord({ value: entry.value }),
      publicErrors: [],
      status: "uncovered",
    });
  }

  for (const [name, alias] of [...walker.aliases.entries()].sort((a, b) =>
    compareStrings(a[0], b[0]),
  )) {
    const allowed = extractStringLiterals(source, alias.node, walker, new Set([name]));
    if (!allowed || allowed.length === 0) continue;
    for (const value of [...new Set(allowed)].sort(compareStrings)) {
      sink({
        feature: "core",
        operation: `${name}=${value}`,
        visibility: "public",
        method: "",
        path: "",
        mode: "allowed-value",
        source: source.rel,
        line: alias.line,
        activation: `type:${name}=${value}`,
        schema: sortedRecord({ type: name, value }),
        publicErrors: [],
        status: "uncovered",
      });
    }
  }
}

async function buildSecurityTestInventory(
  root: string,
  sink: RowSink,
): Promise<void> {
  const packageRoots = [
    join(root, "packages/better-auth/src"),
    join(root, "packages/core/src"),
    ...COMPANION_PACKAGES.map((pkg) => join(root, "packages", pkg, "src")),
  ];
  const seen = new Set<string>();
  for (const directory of packageRoots) {
    if (!(await isDirectory(directory))) continue;
    const sources = await listSourceFiles(root, directory, true, (fileName) =>
      SECURITY_TEST_PATTERN.test(fileName),
    );
    for (const source of sources) {
      const base = source.rel.split("/").pop() ?? "";
      if (!SECURITY_TEST_PATTERN.test(base)) continue;
      if (seen.has(source.rel)) continue;
      seen.add(source.rel);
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
      sink({
        feature: "security",
        operation: source.rel.replace(/^packages\//, ""),
        visibility: "public",
        method: "",
        path: "",
        mode: "security-test",
        source: source.rel,
        line: 1,
        activation: "security-suite",
        schema: sortedRecord({ tests: titles.join(" | ") }),
        publicErrors: [],
        status: "uncovered",
      });
    }
  }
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

  await scanCoreEndpoints({ root: cloneRoot, sink, paths, http });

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
    const indexFile = join(packageDir, "src/index.ts");
    const exports = await collectExports(indexFile, cloneRoot);
    for (const entry of [...exports].sort((a, b) =>
      compareStrings(a.name, b.name),
    )) {
      sink({
        feature: pkg,
        operation: entry.name,
        visibility: "public",
        method: "",
        path: "",
        mode: "package-export",
        source: entry.file.rel,
        line: 1,
        activation: `package:${pkg}.${entry.name}`,
        schema: sortedRecord({ export: entry.kind }),
        publicErrors: [],
        status: "uncovered",
      });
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
      scanEndpointSource({
        source,
        feature: dir,
        defaultActivation: `plugin:${dir}`,
        sink,
        matchedRules,
        matchedConditionals,
      });
    }
  }
  for (const pkg of COMPANION_PACKAGES) {
    for (const source of companionSources) {
      if (!source.rel.startsWith(`packages/${pkg}/src/`)) continue;
      scanEndpointSource({
        source,
        feature: pkg,
        defaultActivation: `package:${pkg}`,
        sink,
        matchedRules,
        matchedConditionals,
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
  await buildOptionInventory(cloneRoot, sink);
  await buildSecurityTestInventory(cloneRoot, sink);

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
