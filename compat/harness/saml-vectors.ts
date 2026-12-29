import { createDecipheriv, createVerify, privateDecrypt, constants, X509Certificate } from "node:crypto";
import { createRequire as createModuleRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";
import type { Vector } from "./vectors.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BETTER_AUTH_ROOT = resolve(COMPAT_ROOT, "..", "..", "better-auth");

type XmlCryptoModule = {
  SignedXml: new (options: Record<string, unknown>) => {
    loadSignature: (node: unknown) => void;
    checkSignature: (xml: string) => boolean;
  };
  ExclusiveCanonicalization: new () => {
    process: (node: unknown, options?: Record<string, unknown>) => string;
  };
};

type XmldomModule = {
  DOMParser: new () => {
    parseFromString: (xml: string, contentType: string) => {
      documentElement: unknown;
      getElementsByTagName: (name: string) => ArrayLike<unknown>;
    };
  };
};

type XmlNodeLike = {
  localName?: string | null;
  nodeName?: string;
  textContent?: string | null;
  childNodes?: ArrayLike<XmlNodeLike>;
  getAttribute?: (name: string) => string | null;
};

function loadXmlReference(): { xmlcrypto: XmlCryptoModule; xmldom: XmldomModule } {
  const require = createModuleRequire(
    join(BETTER_AUTH_ROOT, "packages/sso/package.json"),
  );
  const samlifyPackage = require.resolve("samlify/package.json");
  const nested = createModuleRequire(samlifyPackage);
  return {
    xmlcrypto: nested("xml-crypto") as XmlCryptoModule,
    xmldom: nested("@xmldom/xmldom") as XmldomModule,
  };
}

const DATA = {
  "nowSeconds": 1798545600,
  "privateKeyPem": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDpIRJwLhTHOzA5\nNVUW1OTs2V+2JmDQEAkD92fAZPqULLmf2DlMoCpAl1wcaNCPVXbGbiKFMpOPEJ1L\nHEwyxdMCuvO5em158JUhrK8dvSrwoKt7Yu2lAJqJjQr9d2KkdrD4cvDrp+e0yI1y\nd5rZEsVDIjb+q2kbRvQ+dTOBeme3Z6B8tQhhiNGxirTaR+Bvw5jM/qz9ighBGnKZ\nO7eTCTGXup8LLLlf0RX73mvsQaJQn18If4q3H5fckGPrAXTgUuKRMyUFwsMUnr92\nKoTMS7Xcg4EMJ8SiB8O4zApsGqf8F5J9/20naTERB0gjytU7BBYMSUWBhhRSXGCp\nezCk4T4FAgMBAAECggEAJ72/iugQGrZ4TghNbQr1y3py2nZIYq+ZGdf/E8ki/kdx\njVIq0mkrSr+CsEUd6JFFIiZ8NACfLvBCIB++zZjzk6+TBLdeGj9s7MSnRYaN319E\nXFBM+qfTsEce7H6Bjk+9c10EvOdulF7r3euNthuBDSS0A03tKP07fbo1AYmATL9G\nTLM2DgJgAw0GA7A5gdu3jdtZt3R1unYfZIIqxE7pl1KHPC2jPit+2nOZJXoM58ZC\nRph6hm3exfkqoPeNb+dCrw4RqYdGg3jmTNwt5dEUuvOpJyYPqQ1MTOdjSXm4q8jL\no90q7Sw7965Ydap6Se6aFTOeRjwrPIu6tC8Pp5yhAQKBgQD27vCfuZKk2mNX7npK\nnN8H6UNS2N9dtvoMaSxJBSnANPMAAnDms8UDWwxPt1bwksiqnafZF61bufHxygth\niFfXp12M4nFeFfUx3w020gaRwygEvVd1SIAUwyH7+vosqN0sMrA4coWHL5dATEli\nOxA5QWspi5NNcpcP6vlmyHWm0QKBgQDxsGEUk/hrl+LeyKWYV61Dlgf83PDB2GfZ\nhkZCgHPLEUsXaQvDAMSOacUan7dnLpjJ7/VGCq08I4lxQUQ0WlkGL5GRXVDX9lW8\nwPH6nXG4Tw9QzDgveSFFUcmVETrUeTuDPi8PznslzcUV9PO/V1+mz4DQTPeZ2pHp\noZgoHZUY9QKBgGUmz86+F8IL67HzcIjr5bi55ugjCqy67Ybz9j4bLVUc24Xfehwm\n+8c6Hrrw4V4+4pBxcHZPaqYub1uaZjsXvNQMLRgvEj12RTCerC0Or7458USvwwm6\nHy1iGaO81YpBygf245Tb5LLR3eVq2oywoR6zG5CzKi4JiLPujyd5aihhAoGBAJ3/\nWweT0BOuQE65xp93ubn0K5afbPicGw+12tqAlLIMxRUxw9Gf/97FwGeuP7xBVvq0\nVpiKREOLS79xFkBPS+FiWXw5D6+Oxu/VBpt6L6x4ap+8UYKfYiOp2ukLUXUzJ7ed\ngDCKIDFPembnMi1E1i/7eM8zca3vl/GuhQS8igq9AoGAdCGTVHxni+SdPszuLOL3\nulZZ1JNPWCuyyyEwjNqdlCRqK3oZcFdV1+VACF+Nt3vQT3mowlKHpEEMU+t2K7jx\nZ4IlqUt/ABHrl4W8VO+c78kDSuqGOaF+x6o//HoUmScAYzRzw4nWZ/IfaL6nIO+L\nwVeN2ChVJJwMFHck3MrLmgs=\n-----END PRIVATE KEY-----\n",
  "certPem": "-----BEGIN CERTIFICATE-----\nMIIDPDCCAiSgAwIBAgIUG+ZJ92gK7BfvX52PRufyswdc+YgwDQYJKoZIhvcNAQEL\nBQAwJjEkMCIGA1UEAwwbQmxvb2R5IEF1dGggU0FNTCBWZWN0b3IgSWRQMCAXDTI2\nMTIyOTA0MDAxOFoYDzIxMjYxMjA1MDQwMDE4WjAmMSQwIgYDVQQDDBtCbG9vZHkg\nQXV0aCBTQU1MIFZlY3RvciBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK\nAoIBAQDpIRJwLhTHOzA5NVUW1OTs2V+2JmDQEAkD92fAZPqULLmf2DlMoCpAl1wc\naNCPVXbGbiKFMpOPEJ1LHEwyxdMCuvO5em158JUhrK8dvSrwoKt7Yu2lAJqJjQr9\nd2KkdrD4cvDrp+e0yI1yd5rZEsVDIjb+q2kbRvQ+dTOBeme3Z6B8tQhhiNGxirTa\nR+Bvw5jM/qz9ighBGnKZO7eTCTGXup8LLLlf0RX73mvsQaJQn18If4q3H5fckGPr\nAXTgUuKRMyUFwsMUnr92KoTMS7Xcg4EMJ8SiB8O4zApsGqf8F5J9/20naTERB0gj\nytU7BBYMSUWBhhRSXGCpezCk4T4FAgMBAAGjYDBeMB0GA1UdDgQWBBQ3DKDVgcBi\nofLpAW3JO/O139/64DAfBgNVHSMEGDAWgBQ3DKDVgcBiofLpAW3JO/O139/64DAM\nBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOCAQEA\n0rhbnR4QIKsfjOiqpSyh34tWKO774NKe9rzccUtLZw4XhBIGGJtqQwtpcwDW9C6+\nDhV5O6g3UPVMKT8H5JyyoUrtqKAz8T6cHfkBSyNgo8xE7LJ2qYBybzCwYxj0PsiC\nLF2KUzVqg2ZbowEXAheMbxrbKoSFn4BueZwB3iDKBwzzL7YJf26lA2YCK0H3sh+1\nrDLWHGfvjd8UZJkWTb02CcgTuTfIuayxFxve6gPoGZYy0N64lUT+yLo3rVtaSbgA\noTpo/PevlR3ZEr39Sy7WHKcKAHQPpLL+mQBIaag47I6CscgNsxhYqski3UTudF1O\naOxULQgttwMGLNqDCi/k8Q==\n-----END CERTIFICATE-----\n",
  "c14nInput": "<a:root xmlns:a=\"urn:a\" xmlns:b=\"urn:b\" z=\"1\" a=\"2\"><!-- drop --><b:child xmlns:c=\"urn:c\"> hi &amp; &lt; </b:child><b:empty/></a:root>",
  "canonicalXml": "<a:root xmlns:a=\"urn:a\" a=\"2\" z=\"1\"><b:child xmlns:b=\"urn:b\"> hi &amp; &lt; </b:child><b:empty xmlns:b=\"urn:b\"></b:empty></a:root>",
  "signedXml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#_resp_vec\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>jK2XNk3un4Pb+VqXHrGW4ola0aphXMCTQoFl0ZPTSmE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>TsQymZZOLx5d8ylKtOp0eHJtelW22cz8f4F0E+uaFndN2E/zOO5fQE8KzNHmdozzO6gN+Lvr3qpdxYYu5g+oCoRfs3PEKrrETRZ0JQqLMnfLKcqHLSYsCu/95GKUYWUlliZOb30ucan+ogg2T2P8nTLoERcdPIyjw6tFIFEtf4bPYBcGbnAvGzkbPO3zgCvp0RAgSv9lCYYjwd2r91A6tRORCAwY5Rskexv55Ri71n4K/dI8jZ+kA9vWu83EAXB3QqtQpBram41rpOAuy1bBN+D2BbcnubAjI755dSb7IPy4C9u4LkQiFCUW9jb5Gh5Hc3rD3K/3jQ2oUoQtYEyW2Q==</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDPDCCAiSgAwIBAgIUG+ZJ92gK7BfvX52PRufyswdc+YgwDQYJKoZIhvcNAQELBQAwJjEkMCIGA1UEAwwbQmxvb2R5IEF1dGggU0FNTCBWZWN0b3IgSWRQMCAXDTI2MTIyOTA0MDAxOFoYDzIxMjYxMjA1MDQwMDE4WjAmMSQwIgYDVQQDDBtCbG9vZHkgQXV0aCBTQU1MIFZlY3RvciBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDpIRJwLhTHOzA5NVUW1OTs2V+2JmDQEAkD92fAZPqULLmf2DlMoCpAl1wcaNCPVXbGbiKFMpOPEJ1LHEwyxdMCuvO5em158JUhrK8dvSrwoKt7Yu2lAJqJjQr9d2KkdrD4cvDrp+e0yI1yd5rZEsVDIjb+q2kbRvQ+dTOBeme3Z6B8tQhhiNGxirTaR+Bvw5jM/qz9ighBGnKZO7eTCTGXup8LLLlf0RX73mvsQaJQn18If4q3H5fckGPrAXTgUuKRMyUFwsMUnr92KoTMS7Xcg4EMJ8SiB8O4zApsGqf8F5J9/20naTERB0gjytU7BBYMSUWBhhRSXGCpezCk4T4FAgMBAAGjYDBeMB0GA1UdDgQWBBQ3DKDVgcBiofLpAW3JO/O139/64DAfBgNVHSMEGDAWgBQ3DKDVgcBiofLpAW3JO/O139/64DAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOCAQEA0rhbnR4QIKsfjOiqpSyh34tWKO774NKe9rzccUtLZw4XhBIGGJtqQwtpcwDW9C6+DhV5O6g3UPVMKT8H5JyyoUrtqKAz8T6cHfkBSyNgo8xE7LJ2qYBybzCwYxj0PsiCLF2KUzVqg2ZbowEXAheMbxrbKoSFn4BueZwB3iDKBwzzL7YJf26lA2YCK0H3sh+1rDLWHGfvjd8UZJkWTb02CcgTuTfIuayxFxve6gPoGZYy0N64lUT+yLo3rVtaSbgAoTpo/PevlR3ZEr39Sy7WHKcKAHQPpLL+mQBIaag47I6CscgNsxhYqski3UTudF1OaOxULQgttwMGLNqDCi/k8Q==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:Assertion ID=\"_assert_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>",
  "signatureValue": "TsQymZZOLx5d8ylKtOp0eHJtelW22cz8f4F0E+uaFndN2E/zOO5fQE8KzNHmdozzO6gN+Lvr3qpdxYYu5g+oCoRfs3PEKrrETRZ0JQqLMnfLKcqHLSYsCu/95GKUYWUlliZOb30ucan+ogg2T2P8nTLoERcdPIyjw6tFIFEtf4bPYBcGbnAvGzkbPO3zgCvp0RAgSv9lCYYjwd2r91A6tRORCAwY5Rskexv55Ri71n4K/dI8jZ+kA9vWu83EAXB3QqtQpBram41rpOAuy1bBN+D2BbcnubAjI755dSb7IPy4C9u4LkQiFCUW9jb5Gh5Hc3rD3K/3jQ2oUoQtYEyW2Q==",
  "digestValue": "jK2XNk3un4Pb+VqXHrGW4ola0aphXMCTQoFl0ZPTSmE=",
  "authnXml": "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_req_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://idp.example.test/sso\" AssertionConsumerServiceURL=\"https://sp.example.test/saml/acs\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"><saml:Issuer>https://sp.example.test/saml</saml:Issuer></samlp:AuthnRequest>",
  "samlRequest": "fZFPS8NAEMW/yrL3/HEPgkMSiPZgoGJoogcvZU0Hu5CdTXcmpR9fTBWrh8Jchnm/eTxewdaPE9Sz7GmDhxlZ1MmPxLAcSj1HgmDZMZD1yCADdPXTGkyawxSDhCGM+gK5TlhmjOICadWsSr2NeNgecdDqFSO7QKU2aa5VwzxjQyyWpNQmN7fJjUnMXZ/nsMybVitkcWRlofYiE0OWud2U4sn6acRUkCVjDlrVP64PgXj2GDuMRzfgy2b9i/J/0voxswNr1X7HvHe0c/RxPeH7WcTw2Pdt0j53va6Kr1+whIrVNb8iu1Set7/lVJ8=",
  "signedInput": "SAMLRequest=fZFPS8NAEMW%2FyrL3%2FHEPgkMSiPZgoGJoogcvZU0Hu5CdTXcmpR9fTBWrh8Jchnm%2FeTxewdaPE9Sz7GmDhxlZ1MmPxLAcSj1HgmDZMZD1yCADdPXTGkyawxSDhCGM%2BgK5TlhmjOICadWsSr2NeNgecdDqFSO7QKU2aa5VwzxjQyyWpNQmN7fJjUnMXZ%2FnsMybVitkcWRlofYiE0OWud2U4sn6acRUkCVjDlrVP64PgXj2GDuMRzfgy2b9i%2FJ%2F0voxswNr1X7HvHe0c%2FRxPeH7WcTw2Pdt0j53va6Kr1%2BwhIrVNb8iu1Set7%2FlVJ8%3D&RelayState=%2Fvec&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256",
  "redirectSignature": "Dgq18xp6ZY9aetmPGC45H5TZ+Gd8ZgFsPXMRB0Vn/bgTipQ9jwXh8Yl+LGmV86iLoRr6sjSkCRKjvTQUkQtp8T1iMp2NWdzO8Zm2l6WQBU/qiKX9cMVep1PsuNr4+b0LaYSS0N4Yk+iYvmrTSSr96XlZWRrOmay97sfDYjnaKHNprbYNblYM5tJS8BANM0kroYd4DZ4z1DQmJIarhcqtDUJcF/8L/QEIvVHebtTvtnu/hZgZy/6cZiv+0qu1l4qjFquNhLbY65+/s3bYRkXpzac91LPSR1ZuZhfv3z9TNHGleMkzXej9qqnY6LQAhcxGNtM59ziy9qzHtaDyRPI5zQ==",
  "sigAlg": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
  "encryptedResponseXml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">\n<xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\">\n  <xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/>\n  \n<KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n  <e:EncryptedKey xmlns:e=\"http://www.w3.org/2001/04/xmlenc#\">\n    <e:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\">\n      <DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>\n    </e:EncryptionMethod>\n    <KeyInfo>\n      <X509Data><X509Certificate>MIIDPDCCAiSgAwIBAgIUG+ZJ92gK7BfvX52PRufyswdc+YgwDQYJKoZIhvcNAQELBQAwJjEkMCIGA1UEAwwbQmxvb2R5IEF1dGggU0FNTCBWZWN0b3IgSWRQMCAXDTI2MTIyOTA0MDAxOFoYDzIxMjYxMjA1MDQwMDE4WjAmMSQwIgYDVQQDDBtCbG9vZHkgQXV0aCBTQU1MIFZlY3RvciBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDpIRJwLhTHOzA5NVUW1OTs2V+2JmDQEAkD92fAZPqULLmf2DlMoCpAl1wcaNCPVXbGbiKFMpOPEJ1LHEwyxdMCuvO5em158JUhrK8dvSrwoKt7Yu2lAJqJjQr9d2KkdrD4cvDrp+e0yI1yd5rZEsVDIjb+q2kbRvQ+dTOBeme3Z6B8tQhhiNGxirTaR+Bvw5jM/qz9ighBGnKZO7eTCTGXup8LLLlf0RX73mvsQaJQn18If4q3H5fckGPrAXTgUuKRMyUFwsMUnr92KoTMS7Xcg4EMJ8SiB8O4zApsGqf8F5J9/20naTERB0gjytU7BBYMSUWBhhRSXGCpezCk4T4FAgMBAAGjYDBeMB0GA1UdDgQWBBQ3DKDVgcBiofLpAW3JO/O139/64DAfBgNVHSMEGDAWgBQ3DKDVgcBiofLpAW3JO/O139/64DAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOCAQEA0rhbnR4QIKsfjOiqpSyh34tWKO774NKe9rzccUtLZw4XhBIGGJtqQwtpcwDW9C6+DhV5O6g3UPVMKT8H5JyyoUrtqKAz8T6cHfkBSyNgo8xE7LJ2qYBybzCwYxj0PsiCLF2KUzVqg2ZbowEXAheMbxrbKoSFn4BueZwB3iDKBwzzL7YJf26lA2YCK0H3sh+1rDLWHGfvjd8UZJkWTb02CcgTuTfIuayxFxve6gPoGZYy0N64lUT+yLo3rVtaSbgAoTpo/PevlR3ZEr39Sy7WHKcKAHQPpLL+mQBIaag47I6CscgNsxhYqski3UTudF1OaOxULQgttwMGLNqDCi/k8Q==</X509Certificate></X509Data>\n    </KeyInfo>\n    <e:CipherData>\n      <e:CipherValue>D94zc5fKtQ4dufJnGM2XYFH0K7Hv9R9KvREtI8yYOWpTs+c7kIsyyJ93nqTzcOd8xvO6Dn04RFTizZgz+XL2Vi6AzF/C2npuVPocJxpcQzIXYx1fYOFSda91F3EZj2WlXtXsaxlzAOfUaMmnS2xNlLxqItHQUEnV+5wb7O0a/nT7IzDc61bSz0wMaZ9AMRd4ymCiOoxUFs7trAXUaErxUtwlvdkVTEgMaKYT6m/cm7PZvQQxOlNKC4UlkGFn3pGjBzg4xsjJr/gvoc4xZqRqSdL8H2lRv8kIEHm2bMT59IEMrosw1MAtYfKQ9N1OjQTV6oSYIkXKfs9mRjxPnHsWdA==</e:CipherValue>\n    </e:CipherData>\n  </e:EncryptedKey>\n</KeyInfo>\n\n  <xenc:CipherData>\n    <xenc:CipherValue>qRJmXYKL+nUSWTCdfXq3QFYUg7MQSKNSybTn1o5r4y/piAzI/ODhp246JqwRABrfeSIIoxu6/Yy10F2jdju5uGsIRFxGTYyMMFr2x4Os+JnlwRr/+EFYqXkLpUAMUhqiZh5yYdaGrei+hyeNIrpiOOY7nAXnjxGUOmUSaq3h0OL/7BsNM9Qb6u/WRXrt8s05pZYecz/ryCeB7MP7n5Sxmz8kkDXDSoXcFY1QeGxAuNBDM10o8w1HkIqkwG7vHWMgIcecghU2WnsUcG51JejtFClU3anOw2VpHaJST6MdXkQxlgoRy88aiTuIzCyAdMiIXan8yjUiBr8eBm7OtgQ4c5qn2UcIyNluSUyqtTi03/T1XwUQ5b6Vzh4VYy5MrF51T/DMopW4yL3nEcdT7XV0B4oEdwLtsDs5fVfglIGJLVpTgTEdLAK0eHBHB2SFF9p/GQJg827j7cW2oZLDsDAm/PzzOEfLFOf2/PpUUZ+T8LI=</xenc:CipherValue>\n  </xenc:CipherData>\n</xenc:EncryptedData>\n</saml:EncryptedAssertion></samlp:Response>",
  "decryptedAssertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
  "encryptedKeyAlgorithm": "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
  "dataAlgorithm": "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
  "certFingerprint": "45:76:3C:B7:43:A6:69:7A:BD:02:C2:C5:D1:42:BD:7E:5A:4D:2A:DD:82:1F:6F:61:D3:2A:7B:26:F0:8E:CE:5C",
  "certPublicKeyAlgorithm": "RSA"
} as const;

export function samlVectors(): Vector[] {
  const source =
    "pinned better-auth packages/sso -> samlify@2.13.1 + xml-crypto@6.4.0 and Node crypto/zlib reference fixtures";
  return [
    {
      name: "saml.xml-exc-c14n",
      family: "saml",
      bytes: DATA.c14nInput,
      parameters: { operation: "xml_c14n" },
      source,
      expected: { canonicalXml: DATA.canonicalXml },
    },
    {
      name: "saml.xml-signature",
      family: "saml",
      bytes: DATA.signedXml,
      parameters: {
        operation: "xml_signature",
        certPem: DATA.certPem,
        nowSeconds: DATA.nowSeconds,
      },
      source,
      expected: {
        verified: true,
        signatureValue: DATA.signatureValue,
        digestValue: DATA.digestValue,
      },
    },
    {
      name: "saml.redirect-binding",
      family: "saml",
      bytes: DATA.samlRequest,
      parameters: {
        operation: "redirect_binding",
        signedInput: DATA.signedInput,
        signature: DATA.redirectSignature,
        sigAlg: DATA.sigAlg,
        certPem: DATA.certPem,
        nowSeconds: DATA.nowSeconds,
      },
      source,
      expected: { xml: DATA.authnXml, verified: true },
    },
    {
      name: "saml.xml-encryption",
      family: "saml",
      bytes: DATA.encryptedResponseXml,
      parameters: {
        operation: "xml_encryption",
        privateKeyPem: DATA.privateKeyPem,
        encryptedKeyAlgorithm: DATA.encryptedKeyAlgorithm,
        dataAlgorithm: DATA.dataAlgorithm,
      },
      source,
      expected: {
        assertionXml: DATA.decryptedAssertionXml,
        encryptedKeyAlgorithm: DATA.encryptedKeyAlgorithm,
        dataAlgorithm: DATA.dataAlgorithm,
      },
    },
    {
      name: "saml.certificate",
      family: "saml",
      bytes: DATA.certPem,
      parameters: { operation: "certificate", nowSeconds: DATA.nowSeconds },
      source,
      expected: {
        fingerprintSha256: DATA.certFingerprint,
        publicKeyAlgorithm: DATA.certPublicKeyAlgorithm,
        valid: true,
      },
    },
  ];
}

function localName(node: XmlNodeLike): string {
  return node.localName ?? String(node.nodeName ?? "").replace(/^.*:/, "");
}

function descendants(node: XmlNodeLike, local: string): XmlNodeLike[] {
  const out: XmlNodeLike[] = [];
  const children = node.childNodes ?? [];
  for (let index = 0; index < children.length; index += 1) {
    const child = children[index]!;
    if (localName(child) === local) out.push(child);
    out.push(...descendants(child, local));
  }
  return out;
}

function directChildren(node: XmlNodeLike | undefined, local: string): XmlNodeLike[] {
  if (!node) return [];
  const out: XmlNodeLike[] = [];
  const children = node.childNodes ?? [];
  for (let index = 0; index < children.length; index += 1) {
    const child = children[index]!;
    if (localName(child) === local) out.push(child);
  }
  return out;
}

function parseXml(xml: string): XmlNodeLike {
  const { xmldom } = loadXmlReference();
  const doc = new xmldom.DOMParser().parseFromString(xml, "text/xml");
  return doc.documentElement as XmlNodeLike;
}

export async function verifySamlReference(vector: Vector): Promise<string> {
  const operation = String(vector.parameters.operation ?? "");
  const expected = vector.expected;
  const { xmlcrypto, xmldom } = loadXmlReference();
  if (operation === "xml_c14n") {
    const doc = new xmldom.DOMParser().parseFromString(vector.bytes, "text/xml");
    const canonical = new xmlcrypto.ExclusiveCanonicalization().process(
      doc.documentElement,
      { defaultNamespace: "" },
    );
    if (canonical !== expected.canonicalXml) {
      throw new Error(`saml c14n mismatch for ${vector.name}`);
    }
    return "xml-crypto ExclusiveCanonicalization matched";
  }
  if (operation === "xml_signature") {
    const cert = String(vector.parameters.certPem ?? "");
    const doc = new xmldom.DOMParser().parseFromString(vector.bytes, "text/xml");
    const signature = doc.getElementsByTagName("ds:Signature")[0];
    if (!signature) throw new Error(`saml signature missing for ${vector.name}`);
    const verifier = new xmlcrypto.SignedXml({
      publicCert: cert,
      signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
      canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
    });
    verifier.loadSignature(signature);
    if (!verifier.checkSignature(vector.bytes)) {
      throw new Error(`saml signature verification failed for ${vector.name}`);
    }
    const signatureValue = /<ds:SignatureValue>([^<]+)<\/ds:SignatureValue>/.exec(
      vector.bytes,
    )?.[1];
    const digestValue = /<ds:DigestValue>([^<]+)<\/ds:DigestValue>/.exec(
      vector.bytes,
    )?.[1];
    if (
      signatureValue !== expected.signatureValue ||
      digestValue !== expected.digestValue ||
      expected.verified !== true
    ) {
      throw new Error(`saml signature expected mismatch for ${vector.name}`);
    }
    return "xml-crypto@6.4.0 SignedXml matched signature/digest";
  }
  if (operation === "redirect_binding") {
    const xml = inflateRawSync(Buffer.from(vector.bytes, "base64")).toString(
      "utf8",
    );
    if (xml !== expected.xml || expected.verified !== true) {
      throw new Error(`saml redirect binding mismatch for ${vector.name}`);
    }
    const certPem = String(vector.parameters.certPem ?? "");
    const verifier = createVerify("RSA-SHA256");
    verifier.update(String(vector.parameters.signedInput ?? ""));
    const signature = Buffer.from(
      String(vector.parameters.signature ?? ""),
      "base64",
    );
    const cert = new X509Certificate(certPem);
    if (!verifier.verify(cert.publicKey, signature)) {
      throw new Error(`saml redirect signature failed for ${vector.name}`);
    }
    return "Node zlib + RSA-SHA256 redirect signature matched";
  }
  if (operation === "xml_encryption") {
    const root = parseXml(vector.bytes);
    const encryptedKey = descendants(root, "EncryptedKey")[0];
    const encryptedData = descendants(root, "EncryptedData")[0];
    if (!encryptedKey || !encryptedData) {
      throw new Error(`saml encrypted assertion missing for ${vector.name}`);
    }
    const encKeyMethod = directChildren(encryptedKey, "EncryptionMethod")[0];
    const dataMethod = directChildren(encryptedData, "EncryptionMethod")[0];
    const encKeyAlg = encKeyMethod?.getAttribute?.("Algorithm") ?? "";
    const dataAlg = dataMethod?.getAttribute?.("Algorithm") ?? "";
    const encKeyCipher = descendants(encryptedKey, "CipherValue")[0]?.textContent?.trim() ?? "";
    const cipherData = directChildren(encryptedData, "CipherData")[0];
    const dataCipher = directChildren(cipherData, "CipherValue")[0]?.textContent?.trim() ?? "";
    if (
      encKeyAlg !== expected.encryptedKeyAlgorithm ||
      dataAlg !== expected.dataAlgorithm ||
      encKeyCipher.length === 0 ||
      dataCipher.length === 0
    ) {
      throw new Error(`saml encryption algorithms/cipher mismatch for ${vector.name}`);
    }
    const cek = privateDecrypt(
      {
        key: String(vector.parameters.privateKeyPem ?? ""),
        padding: constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha1",
      },
      Buffer.from(encKeyCipher, "base64"),
    );
    const cipherBytes = Buffer.from(dataCipher, "base64");
    const decipher = createDecipheriv("aes-256-cbc", cek, cipherBytes.subarray(0, 16));
    const plaintext = Buffer.concat([
      decipher.update(cipherBytes.subarray(16)),
      decipher.final(),
    ]).toString("utf8");
    if (plaintext !== expected.assertionXml) {
      throw new Error(`saml encrypted assertion plaintext mismatch for ${vector.name}`);
    }
    return "Node RSA-OAEP + AES-256-CBC decrypted assertion matched";
  }
  if (operation === "certificate") {
    const cert = new X509Certificate(vector.bytes);
    const nowSeconds = Number(vector.parameters.nowSeconds);
    const valid =
      Date.parse(cert.validFrom) / 1000 <= nowSeconds &&
      nowSeconds <= Date.parse(cert.validTo) / 1000;
    const keyType = cert.publicKey.asymmetricKeyType;
    const algorithm =
      keyType === "rsa" ? "RSA" : keyType === "ec" ? "EC" : "UNKNOWN";
    if (
      cert.fingerprint256 !== expected.fingerprintSha256 ||
      algorithm !== expected.publicKeyAlgorithm ||
      valid !== expected.valid
    ) {
      throw new Error(`saml certificate vector mismatch for ${vector.name}`);
    }
    return "Node X509Certificate fingerprint/algorithm/validity matched";
  }
  throw new Error(`unknown saml vector operation ${operation}`);
}
