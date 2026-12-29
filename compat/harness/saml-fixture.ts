import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { createSign, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(COMPAT_ROOT, "..");
const BETTER_AUTH_ROOT = resolve(REPO_ROOT, "..", "better-auth");

const SAML_NS_ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAML_NS_PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML_NS_METADATA = "urn:oasis:names:tc:SAML:2.0:metadata";
const SAML_NS_XMLDSIG = "http://www.w3.org/2000/09/xmldsig#";

const SIGNATURE_ALGORITHM_RSA_SHA256 =
  "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

type SamlifyModule = {
  SamlLib: {
    constructSAMLSignature: (input: Record<string, unknown>) => string;
    encryptAssertion: (
      idp: unknown,
      sp: unknown,
      xml: string,
    ) => Promise<string>;
  };
  Utility: { normalizeCerString: (cert: string) => string };
  IdentityProvider: (input: Record<string, unknown>) => unknown;
  ServiceProvider: (input: Record<string, unknown>) => unknown;
  Constants: { wording: { binding: { redirect: string } } };
};

function loadSamlify(): SamlifyModule {
  const require = createRequire(
    join(BETTER_AUTH_ROOT, "packages/sso/package.json"),
  );
  const loaded = require("samlify") as Record<string, unknown>;
  const saml = (loaded.default ?? loaded) as SamlifyModule;
  if (!saml || typeof saml.SamlLib?.constructSAMLSignature !== "function") {
    throw new Error("Pinned samlify module is unavailable");
  }
  return saml;
}

function openssl(args: string[]): void {
  const result = spawnSync("openssl", args, {
    encoding: "utf8",
    timeout: 30_000,
  });
  if (result.status !== 0) {
    throw new Error(`openssl failed: ${result.stderr}`);
  }
}

async function generateSelfSigned(
  label: string,
): Promise<{ key: string; cert: string }> {
  const directory = await mkdtemp("/tmp/opencode/saml-fixture-");
  try {
    const keyPath = join(directory, "key.pem");
    const certPath = join(directory, "cert.pem");
    openssl([
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "2",
      "-subj",
      `/CN=${label}`,
      "-addext",
      "basicConstraints=critical,CA:FALSE",
      "-addext",
      "keyUsage=critical,digitalSignature",
    ]);
    return {
      key: await readFile(keyPath, "utf8"),
      cert: await readFile(certPath, "utf8"),
    };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

export type SamlResponseOptions = {
  providerId: string;
  origin: string;
  basePath: string;
  idpEntityId: string;
  spEntityId: string;
  email: string;
  nameId?: string | undefined;
  inResponseTo?: string | undefined;
  assertionId?: string | undefined;
  responseId?: string | undefined;
  sessionIndex?: string | undefined;
  notBefore?: string | undefined;
  notOnOrAfter?: string | undefined;
  destination?: string | undefined;
  recipient?: string | undefined;
  audience?: string | undefined;
  issuer?: string | undefined;
  signAssertion?: boolean | undefined;
  signResponse?: boolean | undefined;
  attributes?: Record<string, string | string[]> | undefined;
  includeAudience?: boolean | undefined;
  includeConditions?: boolean | undefined;
  includeRecipient?: boolean | undefined;
  includeDestination?: boolean | undefined;
  includeSignature?: boolean | undefined;
  signatureAlgorithm?: string | undefined;
  omitTimestamps?: boolean | undefined;
  extraAssertions?: string | undefined;
  nameIdFormat?: string | undefined;
};

export type SamlFixture = {
  saml: SamlifyModule;
  idpKey: string;
  idpCert: string;
  idpCertBody: string;
  spKey: string;
  spCert: string;
  idpEntityId: string;
  spEntityId: string;
  idpMetadataXml: string;
  acsUrl(origin: string, basePath: string, providerId: string): string;
  buildResponse(options: SamlResponseOptions): string;
  signXml(
    xml: string,
    options?: {
      assertion?: boolean;
      key?: string;
      cert?: string;
      algorithm?: string;
    },
  ): string;
  encryptResponse(xml: string, idpMetadata: string): Promise<string>;
  parseRedirect(url: string): {
    url: URL;
    samlRequest?: string | undefined;
    relayState?: string | undefined;
    sigAlg?: string | undefined;
    signature?: string | undefined;
    authnRequestId?: string | undefined;
  };
  buildLogoutRequest(input: {
    destination: string;
    idpEntityId: string;
    nameId: string;
    sessionIndex?: string;
    relayState?: string;
  }): string;
  buildLogoutResponse(input: {
    destination: string;
    idpEntityId: string;
    inResponseTo?: string;
    relayState?: string;
    statusCode?: string;
  }): string;
  signRedirect(
    url: string,
    key?: string,
    algorithm?: string,
  ): string;
};

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

export async function createSamlFixture(): Promise<SamlFixture> {
  const saml = loadSamlify();
  const idp = await generateSelfSigned("Bloody Auth SAML Test IdP");
  const sp = await generateSelfSigned("Bloody Auth SAML Test SP");
  const idpEntityId = "https://idp.example.test/metadata";
  const spEntityId = "https://sp.example.test/saml";
  const idpCertBody = saml.Utility.normalizeCerString(idp.cert);
  const idpMetadataXml = `<md:EntityDescriptor xmlns:md="${SAML_NS_METADATA}" xmlns:ds="${SAML_NS_XMLDSIG}" entityID="${idpEntityId}"><md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="${SAML_NS_PROTOCOL}"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${idpCertBody}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${idpCertBody}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/slo"/><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.test/slo"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`;

  const acsUrl = (origin: string, basePath: string, providerId: string) =>
    `${origin}${basePath}/sso/saml2/sp/acs/${providerId}`;

  const signXml: SamlFixture["signXml"] = (xml, options = {}) => {
    const assertion = options.assertion === true;
    return saml.SamlLib.constructSAMLSignature({
      rawSamlMessage: xml,
      ...(assertion
        ? {
            referenceTagXPath:
              "/*[local-name(.)='Response']/*[local-name(.)='Assertion']",
          }
        : {}),
      privateKey: options.key ?? idp.key,
      signatureAlgorithm: options.algorithm ?? SIGNATURE_ALGORITHM_RSA_SHA256,
      signingCert: saml.Utility.normalizeCerString(options.cert ?? idp.cert),
      isBase64Output: false,
      isMessageSigned: !assertion,
      signatureConfig: {
        prefix: "ds",
        location: {
          reference: assertion
            ? "/*[local-name(.)='Response']/*[local-name(.)='Assertion']/*[local-name(.)='Issuer']"
            : "/*[local-name(.)='Response']/*[local-name(.)='Issuer']",
          action: "after",
        },
      },
    });
  };

  const buildResponse: SamlFixture["buildResponse"] = (options) => {
    const now = new Date().toISOString();
    const notBefore = options.notBefore ?? new Date(Date.now() - 60_000).toISOString();
    const notOnOrAfter =
      options.notOnOrAfter ?? new Date(Date.now() + 300_000).toISOString();
    const responseId = options.responseId ?? `_resp_${randomBytes(8).toString("hex")}`;
    const assertionId =
      options.assertionId ?? `_assert_${randomBytes(8).toString("hex")}`;
    const sessionIndex =
      options.sessionIndex ?? `_session_${randomBytes(8).toString("hex")}`;
    const destination =
      options.destination ?? acsUrl(options.origin, options.basePath, options.providerId);
    const recipient = options.recipient ?? destination;
    const audience = options.audience ?? options.spEntityId;
    const issuer = options.issuer ?? options.idpEntityId;
    const nameId = options.nameId ?? options.email;
    const nameIdFormat =
      options.nameIdFormat ??
      "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    const attributes = options.attributes ?? { email: options.email };
    const attributeXml = Object.entries(attributes)
      .map(([name, raw]) => {
        const values = Array.isArray(raw) ? raw : [raw];
        return `<saml:Attribute Name="${escapeXml(name)}">${values
          .map(
            (value) =>
              `<saml:AttributeValue>${escapeXml(String(value))}</saml:AttributeValue>`,
          )
          .join("")}</saml:Attribute>`;
      })
      .join("");
    const destinationAttr =
      options.includeDestination === false
        ? ""
        : ` Destination="${escapeXml(destination)}"`;
    const inResponseToAttr =
      options.inResponseTo !== undefined
        ? ` InResponseTo="${escapeXml(options.inResponseTo)}"`
        : "";
    const recipientAttr =
      options.includeRecipient === false
        ? ""
        : ` Recipient="${escapeXml(recipient)}"`;
    const conditions =
      options.includeConditions === false
        ? ""
        : options.omitTimestamps
          ? `<saml:Conditions>${
              options.includeAudience === false
                ? ""
                : `<saml:AudienceRestriction><saml:Audience>${escapeXml(audience)}</saml:Audience></saml:AudienceRestriction>`
            }</saml:Conditions>`
          : `<saml:Conditions NotBefore="${escapeXml(notBefore)}" NotOnOrAfter="${escapeXml(notOnOrAfter)}">${
              options.includeAudience === false
                ? ""
                : `<saml:AudienceRestriction><saml:Audience>${escapeXml(audience)}</saml:Audience></saml:AudienceRestriction>`
            }</saml:Conditions>`;
    const xml = `<samlp:Response xmlns:samlp="${SAML_NS_PROTOCOL}" xmlns:saml="${SAML_NS_ASSERTION}" ID="${escapeXml(responseId)}" Version="2.0" IssueInstant="${now}"${destinationAttr}${inResponseToAttr}><saml:Issuer>${escapeXml(issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="${escapeXml(assertionId)}" Version="2.0" IssueInstant="${now}"><saml:Issuer>${escapeXml(issuer)}</saml:Issuer><saml:Subject><saml:NameID Format="${escapeXml(nameIdFormat)}">${escapeXml(nameId)}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${escapeXml(notOnOrAfter)}"${recipientAttr}${inResponseToAttr}/></saml:SubjectConfirmation></saml:Subject>${conditions}<saml:AuthnStatement AuthnInstant="${now}" SessionIndex="${escapeXml(sessionIndex)}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>${
      attributeXml
        ? `<saml:AttributeStatement>${attributeXml}</saml:AttributeStatement>`
        : ""
    }</saml:Assertion>${options.extraAssertions ?? ""}</samlp:Response>`;
    if (options.includeSignature === false) return xml;
    let signed = xml;
    if (options.signAssertion) {
      signed = signXml(signed, {
        assertion: true,
        ...(options.signatureAlgorithm !== undefined
          ? { algorithm: options.signatureAlgorithm }
          : {}),
      });
    }
    if (options.signResponse !== false) {
      signed = signXml(signed, {
        assertion: false,
        ...(options.signatureAlgorithm !== undefined
          ? { algorithm: options.signatureAlgorithm }
          : {}),
      });
    }
    return signed;
  };

  const encryptResponse: SamlFixture["encryptResponse"] = async (
    xml,
    idpMetadata,
  ) => {
    const encryptionCert = idp.cert
      .replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----/g, "")
      .replace(/\s+/g, "");
    const spMetadata = `<md:EntityDescriptor xmlns:md="${SAML_NS_METADATA}" entityID="${spEntityId}"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="${SAML_NS_XMLDSIG}"><ds:X509Data><ds:X509Certificate>${encryptionCert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.test/saml/acs"/></md:SPSSODescriptor></md:EntityDescriptor>`;
    const identityProvider = saml.IdentityProvider({
      metadata: idpMetadata,
      privateKey: idp.key,
      isAssertionEncrypted: true,
    });
    const serviceProvider = saml.ServiceProvider({ metadata: spMetadata });
    const encrypted = await saml.SamlLib.encryptAssertion(
      identityProvider,
      serviceProvider,
      xml,
    );
    return Buffer.from(encrypted, "base64").toString("utf8");
  };

  const parseRedirect: SamlFixture["parseRedirect"] = (url) => {
    const parsed = new URL(url);
    const samlRequest = parsed.searchParams.get("SAMLRequest") ?? undefined;
    const relayState = parsed.searchParams.get("RelayState") ?? undefined;
    const sigAlg = parsed.searchParams.get("SigAlg") ?? undefined;
    const signature = parsed.searchParams.get("Signature") ?? undefined;
    let authnRequestId: string | undefined;
    if (samlRequest) {
      let xml: string | undefined;
      try {
        const raw = Buffer.from(samlRequest, "base64");
        xml = inflateRawSync(raw).toString("utf8");
      } catch {
        try {
          xml = Buffer.from(samlRequest, "base64").toString("utf8");
        } catch {
          xml = undefined;
        }
      }
      if (xml) {
        const match = xml.match(/\bID="([^"]+)"/);
        if (match) authnRequestId = match[1];
      }
    }
    return { url: parsed, samlRequest, relayState, sigAlg, signature, authnRequestId };
  };

  const signRedirect: SamlFixture["signRedirect"] = (
    url,
    key = sp.key,
    algorithm = SIGNATURE_ALGORITHM_RSA_SHA256,
  ) => {
    const parsed = new URL(url);
    const params = new URLSearchParams();
    for (const name of ["SAMLRequest", "RelayState"]) {
      const value = parsed.searchParams.get(name);
      if (value !== null) params.set(name, value);
    }
    params.set("SigAlg", algorithm);
    const signed = `${parsed.origin}${parsed.pathname}?${params.toString()}`;
    const signer = createSign("RSA-SHA256");
    signer.update(signed);
    const signature = signer.sign(key, "base64");
    parsed.searchParams.set("SigAlg", algorithm);
    parsed.searchParams.set("Signature", signature);
    return parsed.toString();
  };

  const buildLogoutRequest: SamlFixture["buildLogoutRequest"] = (input) => {
    const id = `_logout_req_${randomBytes(8).toString("hex")}`;
    const now = new Date().toISOString();
    const sessionIndexXml =
      input.sessionIndex !== undefined
        ? `<samlp:SessionIndex>${escapeXml(input.sessionIndex)}</samlp:SessionIndex>`
        : "";
    return `<samlp:LogoutRequest xmlns:samlp="${SAML_NS_PROTOCOL}" xmlns:saml="${SAML_NS_ASSERTION}" ID="${id}" Version="2.0" IssueInstant="${now}" Destination="${escapeXml(input.destination)}"><saml:Issuer>${escapeXml(input.idpEntityId)}</saml:Issuer><saml:NameID>${escapeXml(input.nameId)}</saml:NameID>${sessionIndexXml}</samlp:LogoutRequest>`;
  };

  const buildLogoutResponse: SamlFixture["buildLogoutResponse"] = (input) => {
    const id = `_logout_resp_${randomBytes(8).toString("hex")}`;
    const now = new Date().toISOString();
    const status = input.statusCode ?? "urn:oasis:names:tc:SAML:2.0:status:Success";
    const inResponseTo =
      input.inResponseTo !== undefined
        ? ` InResponseTo="${escapeXml(input.inResponseTo)}"`
        : "";
    return `<samlp:LogoutResponse xmlns:samlp="${SAML_NS_PROTOCOL}" xmlns:saml="${SAML_NS_ASSERTION}" ID="${id}" Version="2.0" IssueInstant="${now}" Destination="${escapeXml(input.destination)}"${inResponseTo}><saml:Issuer>${escapeXml(input.idpEntityId)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="${escapeXml(status)}"/></samlp:Status></samlp:LogoutResponse>`;
  };

  return {
    saml,
    idpKey: idp.key,
    idpCert: idp.cert,
    idpCertBody,
    spKey: sp.key,
    spCert: sp.cert,
    idpEntityId,
    spEntityId,
    idpMetadataXml,
    acsUrl,
    buildResponse,
    signXml,
    encryptResponse,
    parseRedirect,
    buildLogoutRequest,
    buildLogoutResponse,
    signRedirect,
  };
}

export function samlResponseField(xml: string, name: string): string | undefined {
  const match = xml.match(new RegExp(`\\b${name}="([^"]*)"`));
  return match?.[1];
}

export function samlPostBody(fields: Record<string, string>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) {
    params.set(key, value);
  }
  return params.toString();
}

export { SAML_NS_ASSERTION, SAML_NS_PROTOCOL, SAML_NS_METADATA, SAML_NS_XMLDSIG };
