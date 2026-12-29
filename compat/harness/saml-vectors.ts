import { createDecipheriv, createHash, createPrivateKey, createVerify, privateDecrypt, constants, X509Certificate } from "node:crypto";
import { createRequire as createModuleRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";
import type { Vector } from "./vectors.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BETTER_AUTH_ROOT = resolve(COMPAT_ROOT, "..", "..", "better-auth");

function rsaModPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function bytesToBigIntBE(bytes: Buffer): bigint {
  return bytes.length === 0 ? 0n : BigInt(`0x${bytes.toString("hex")}`);
}

function bigIntToBytesBE(value: bigint, length: number): Buffer {
  const hex = value.toString(16).padStart(length * 2, "0");
  return Buffer.from(hex, "hex");
}

function mgf1(seed: Buffer, length: number, hashAlg: string): Buffer {
  const chunks: Buffer[] = [];
  let total = 0;
  for (let counter = 0; total < length; counter += 1) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter, 0);
    const digest = createHash(hashAlg).update(seed).update(c).digest();
    chunks.push(digest);
    total += digest.length;
  }
  return Buffer.concat(chunks).subarray(0, length);
}

function rsaPrivateDecryptCompat(
  keyPem: string,
  ciphertext: Buffer,
  mode: "pkcs1" | "oaep",
  oaepHash = "sha1",
  mgf1Hash = "sha1",
): Buffer {
  const jwk = createPrivateKey(keyPem).export({ format: "jwk" }) as {
    n?: string;
    d?: string;
  };
  if (!jwk.n || !jwk.d) throw new Error("RSA private key JWK missing n/d");
  const nBytes = Buffer.from(jwk.n, "base64url");
  const k = nBytes.length;
  if (ciphertext.length !== k) throw new Error("RSA ciphertext length mismatch");
  const em = bigIntToBytesBE(
    rsaModPow(
      bytesToBigIntBE(ciphertext),
      bytesToBigIntBE(Buffer.from(jwk.d, "base64url")),
      bytesToBigIntBE(nBytes),
    ),
    k,
  );
  if (mode === "pkcs1") {
    if (em[0] !== 0x00 || em[1] !== 0x02) throw new Error("RSA PKCS#1 v1.5 invalid header");
    const sep = em.indexOf(0x00, 2);
    if (sep < 10) throw new Error("RSA PKCS#1 v1.5 invalid padding");
    return em.subarray(sep + 1);
  }
  const lHash = createHash(oaepHash).update(Buffer.alloc(0)).digest();
  const hLen = lHash.length;
  if (em[0] !== 0x00 || k < 2 * hLen + 2) throw new Error("RSA OAEP decoding error");
  const maskedSeed = em.subarray(1, 1 + hLen);
  const maskedDb = em.subarray(1 + hLen);
  const seedMask = mgf1(maskedDb, hLen, mgf1Hash);
  const seed = Buffer.alloc(hLen);
  for (let i = 0; i < hLen; i += 1) seed[i] = maskedSeed[i]! ^ seedMask[i]!;
  const dbMask = mgf1(seed, k - hLen - 1, mgf1Hash);
  const db = Buffer.alloc(k - hLen - 1);
  for (let i = 0; i < db.length; i += 1) db[i] = maskedDb[i]! ^ dbMask[i]!;
  if (!db.subarray(0, hLen).equals(lHash)) throw new Error("RSA OAEP lHash mismatch");
  let idx = hLen;
  while (idx < db.length && db[idx] === 0x00) idx += 1;
  if (idx >= db.length || db[idx] !== 0x01) throw new Error("RSA OAEP separator missing");
  return db.subarray(idx + 1);
}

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
  "certPublicKeyAlgorithm": "RSA",
  "normalizationInput": "﻿<a:root xmlns:a=\"urn:a\" x=\"1\t2\" y=\"3&#x9;4\" z=\"line1\r\nline2\">hi\r\nthere\rand&#xD;end</a:root>",
  "normalizationCanonicalXml": "<a:root xmlns:a=\"urn:a\" x=\"1 2\" y=\"3&#x9;4\" z=\"line1 line2\">hi\nthere\nand&#xD;end</a:root>",
  "normalizedSignedXml": "﻿<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_norm\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\" Note=\"a b\">\n  <saml:Issuer>https://idp.example.test/metadata</saml:Issuer><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#_resp_norm\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>CTSKsFjIzx4D0EgFjzBAMxgmnchhhEUDxIBLPe7P9WE=</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>m3wlgXu0OVbHbR9w+ecahuMWO1+hnFwwRxKbGSWy8OUVDIE4hNuk73ZotHNfd/SkUZP2EU3hhYiZG5k3jibp5Ihie9GdEjaLsE9vdJEGaALYkgTWylGl35ZE2UI65rYLn7Wz6K/4ayfUYUaCfbfsimSGv2wMWt2XAcS9T6+otKoMEq322tBglebfv9X03mtyMEcWyKNLF86wAsj04rgd2ELXZPsLhdTiKRJlEXge2j0/vykxTsZCF+K7FHxGkx9QyGRTGSWy7l+8C44RvEUs5y+1T5jpN+2QDl1aR+ytubojS+r8nuhlJ7RJgVbrago+xgCC0i2iOhidJCRnVrnbQg==</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIDPDCCAiSgAwIBAgIUG+ZJ92gK7BfvX52PRufyswdc+YgwDQYJKoZIhvcNAQELBQAwJjEkMCIGA1UEAwwbQmxvb2R5IEF1dGggU0FNTCBWZWN0b3IgSWRQMCAXDTI2MTIyOTA0MDAxOFoYDzIxMjYxMjA1MDQwMDE4WjAmMSQwIgYDVQQDDBtCbG9vZHkgQXV0aCBTQU1MIFZlY3RvciBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDpIRJwLhTHOzA5NVUW1OTs2V+2JmDQEAkD92fAZPqULLmf2DlMoCpAl1wcaNCPVXbGbiKFMpOPEJ1LHEwyxdMCuvO5em158JUhrK8dvSrwoKt7Yu2lAJqJjQr9d2KkdrD4cvDrp+e0yI1yd5rZEsVDIjb+q2kbRvQ+dTOBeme3Z6B8tQhhiNGxirTaR+Bvw5jM/qz9ighBGnKZO7eTCTGXup8LLLlf0RX73mvsQaJQn18If4q3H5fckGPrAXTgUuKRMyUFwsMUnr92KoTMS7Xcg4EMJ8SiB8O4zApsGqf8F5J9/20naTERB0gjytU7BBYMSUWBhhRSXGCpezCk4T4FAgMBAAGjYDBeMB0GA1UdDgQWBBQ3DKDVgcBiofLpAW3JO/O139/64DAfBgNVHSMEGDAWgBQ3DKDVgcBiofLpAW3JO/O139/64DAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOCAQEA0rhbnR4QIKsfjOiqpSyh34tWKO774NKe9rzccUtLZw4XhBIGGJtqQwtpcwDW9C6+DhV5O6g3UPVMKT8H5JyyoUrtqKAz8T6cHfkBSyNgo8xE7LJ2qYBybzCwYxj0PsiCLF2KUzVqg2ZbowEXAheMbxrbKoSFn4BueZwB3iDKBwzzL7YJf26lA2YCK0H3sh+1rDLWHGfvjd8UZJkWTb02CcgTuTfIuayxFxve6gPoGZYy0N64lUT+yLo3rVtaSbgAoTpo/PevlR3ZEr39Sy7WHKcKAHQPpLL+mQBIaag47I6CscgNsxhYqski3UTudF1OaOxULQgttwMGLNqDCi/k8Q==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>\n  <samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\n  <saml:Assertion ID=\"_assert_norm\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\">\n    <saml:Issuer>https://idp.example.test/metadata</saml:Issuer>\n    <saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject>\n  </saml:Assertion>\n</samlp:Response>",
  "normalizedSignatureValue": "m3wlgXu0OVbHbR9w+ecahuMWO1+hnFwwRxKbGSWy8OUVDIE4hNuk73ZotHNfd/SkUZP2EU3hhYiZG5k3jibp5Ihie9GdEjaLsE9vdJEGaALYkgTWylGl35ZE2UI65rYLn7Wz6K/4ayfUYUaCfbfsimSGv2wMWt2XAcS9T6+otKoMEq322tBglebfv9X03mtyMEcWyKNLF86wAsj04rgd2ELXZPsLhdTiKRJlEXge2j0/vykxTsZCF+K7FHxGkx9QyGRTGSWy7l+8C44RvEUs5y+1T5jpN+2QDl1aR+ytubojS+r8nuhlJ7RJgVbrago+xgCC0i2iOhidJCRnVrnbQg==",
  "normalizedDigestValue": "CTSKsFjIzx4D0EgFjzBAMxgmnchhhEUDxIBLPe7P9WE=",
  "encryptionVectors": [
    {
      "name": "rsa15-aes128cbc",
      "xml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_rsa15-aes128cbc\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion><xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-1_5\"></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>g0TmlVB77L4vcUareTDi43JWHTC1jIsIKuHswJeWAC+MtfWppCFW0iyp8AMR14Q/+6ZVYZLW0S2MdPaQomaSjMCH+egmRdYzuDaQVVdt1eXLrts4VHAS8XzXQqzMUfkA4bDXt4VDfHMVy72Gjt+WRC9LLzzjyYGxO9KbABsWFJWs/S36ZBfY7UPRDBGMFEoaXMI06T1Df0e7TybGmDdDBZHGE4Zt1feenhlyLAQ7ZdBKBTbXVeH+2y0Sa7y44qwR/t2K+p5sMVs4jWHBAVV2kQ3rfoQrDl+3FVAp5+WfDumovHoJrJge5m/6Efwpb+uxsJhTAVWEyBUCyj2Yztg1/A==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>Aw4ZJC86RVBbZnF8h5KdqAf94LoVzVqdKAB8Ej3YCPYRwvnKU3FBGqXXA4IGh9fG3qE1CD8+wdXv+siRy3cSlZcfQ4pvrFhKVq25RJdrS0mFd6pRNgkYGKGXWmJf1FenI4Qr6KZ/9IVYwVVPsoC6SzSqGiU+ZctJpxFw0IBNTGwtI7L7/9l8vq8n21WKNeMRn/iXZaEQG0yhRdmNNE22jqUfgiuuaYrHS04h0C3Vw8OcNN+mhPGiT+KnEYtd/vYejawXjgWW634lZWs03mLU6vuNuRgrYr/ndNgHgSTrIKf7IDmHVxGJPtwfavDSAPwii3giQjY+eQYWCKWcFoEDS9f64X/Lb4SPLejdOCzelPTFStsGQrXZVPFTge7WBA0T8zVhEA/0A5jGaazZl993Bs/+F3HdEE9vRl9H6ayl2q6h1EEk2/Ta7rJxRKvW6MCS+6k4gBK+tRxjVPN70VZIiJh5s9rXXqkJW2oXO3BDGlM=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>",
      "assertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
      "keyAlg": "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
      "dataAlg": "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
      "digestUri": "",
      "mgfUri": "",
      "digestHash": "sha1",
      "mgfHash": "sha1"
    },
    {
      "name": "oaep-default-aes192cbc",
      "xml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_oaep-default-aes192cbc\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion><xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes192-cbc\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>0b5ziCaCXldO6frb0OfLVi1xG8NOLL7l/yNN9MTNzx2udGy6bUiW4i9NuPAmU0VFDXPOD4C4eMdmyr13V8DuepClkWz+11KYDfSinZ7fQbOPNUBSVIzH21OcwhvQ4M9Hh0yhKZzIj32g9uhGNkqahRiOWm38eDuai3cSfVIxWszKLEUWubMbYGQ4PRKi1frjAzMduLmnBbzxsQ/Ou72XdvGbT5vECaolzwZQquwZ8wv5MZqPrZAH4zNSRshjjzVX742Dd/r4gbNXBQR/u/fKtfxOe7DtE4KmsszpJ3kkW22krkZNelOEiV7LNGGcDVcavqw/OBurjKN3WOKgRDmrjA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>Aw4ZJC86RVBbZnF8h5KdqCUk4Kwn+RPwRA7xxbCGFdCrLrrg7NpmwU/sufV4+Gjppouzv+t/GvRZK2YKmkhqvEgr0Y+z6vw8Da7PhcVGSgII3W1T8AGm9pQBOcJEv8sHyAyK30iru1pJ9HUG3y+eNLl0ltriOP7dU9hhAXVx7o0Eq7PiteojZa3ZFHdpZP04c2F011NcvkFLtuxJVCz0cJ3fIYDa587TFltvJBaYAOsnuE0W2HPHF8BVqTWvB2uLGJLr5WWhsvmc8IPF1LZdwxWG/fM64T5eY+Lu002K0QLyLtTGXxnvdbD6o3o47e7Zac8i/6VQXnyCczMPQjSaS+HW0gCa4yf0Wod6CP7aR1Lh1uvXY7XARoh1QuL8JjBPd5lqsRJBnRe5TIvt7lP6nhL/VMHj7hkPY46CvPdp5XTJW1BwkqNzzC+V3ZB/BRLPIr4WQVMIwerLnpp4Ja84OjI8W8UDA3W5bcnFsWydD8Y=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>",
      "assertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
      "keyAlg": "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
      "dataAlg": "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
      "digestUri": "",
      "mgfUri": "",
      "digestHash": "sha1",
      "mgfHash": "sha1"
    },
    {
      "name": "oaep-sha256digest-aes256cbc",
      "xml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_oaep-sha256digest-aes256cbc\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion><xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"><ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>RinsTgsQfn6+ADJRNZB/Ba3kn+ZsyABGCmNKXs0NYOb/6+WgLckbJqA36GF0tUsmlRriXNa6pBu5dFtgriouTAMP02FXqo0BGARKc38U5aDQrmgnOw6XQ9VfB4sv6ioCiUh193PtZ/7LA1Epm9oVrl4m7D3qUQiZKCbpVZTpP8P8pFAx25eSc/HsIUxDpV5TmdKWO6fCucWcMLVswcgSSKOIj7OSGeQPCjgHD9L9irMDwlGNyjYU5pmxRXQChO0kqlhBSXUXPpyiAmA/8PqM17w6x2qcqMQ9h9ij9sk8ITCR9NGGbg+6x+iBjYbbkPnf8xI6bVL6s+5C5mzHPKlSgQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>Aw4ZJC86RVBbZnF8h5KdqHSqWnjSsjMq4BJtCUW/4oCi3eNZhxRpMyuRWwU3hXJyU6d3lgm52iN3HWNdmRgoTDFUdgDf1+OmFn7T1ZKpMFDh/RTSNZYFkAAydCKL5ROE6JBRhBYQRW13vKmcEx5Tc1SAgh2ODKrtNCF6rIrcjWpnXJJU0OUdni3qkSSc3HNng0UP1rsOHiOB8Bqyf6z5PPFs+id0aFjxrDeUE460lVVbUcKg6wKlB+dwW88Kgq9ax3ZNeCom/AhHsxg2aIaOGEofQJKZU0ydM/sv91Y6g+EwuWGrPEMCG/X1grW88O8Bp4xNr0Q2lNbgmHuxZ2hJFeraN8IAhIsbxNyp7K9zk0l1jjOLLdEx4wyMrHEFpNquGloGtjkl35g31AvzBpG3MTj6Ym+UnWQzH4zjaib/+0NDcHR+5ZadhVDePSuqDOCli++wp0XGQr0YbdENnzeA9qEVlGw1sGIJl7sCPL4UR2I=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>",
      "assertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
      "keyAlg": "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
      "dataAlg": "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
      "digestUri": "http://www.w3.org/2001/04/xmlenc#sha256",
      "mgfUri": "",
      "digestHash": "sha256",
      "mgfHash": "sha1"
    },
    {
      "name": "oaep11-sha256digest-mgfdefault-aes256cbc",
      "xml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_oaep11-sha256digest-mgfdefault-aes256cbc\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion><xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"><ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>v/K1G2TtnemW8yRg2X4MitlELcOkzo1i7AzLgCOz0Sz5Pk9XSqfES40uh2tUI/NDTNvmYMjhil7DYLbwcOqh1IIoR9ebCa+ThPOPZ33jO5/5E+yEo1fG/7zXCemJcwuVHM+9mWXuIQpIxzX2gn5FagOB8dMKBvEa0mRW+6TZt9P0FgNk1CVmH5648PB9zq0qCLHrA+3XYRxBq8LYgNtk/A9AWUalE+lxjjQFJOWZxr9pPLCPr6ZG51JpB2BxCp+qTbk+P9uGSLCN/9WXFxSJCoV4ynOS/ByJDpk4/dCsTEPBAe6RoMxU42/IHlSri4fLWYUQ24vbXXOUgXL52CDumg==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>Aw4ZJC86RVBbZnF8h5KdqLrwamXLNA6L7V8D1j0p6YYZaoPj5X5HlwBNu0zU1O0Ghflw6inzstVVJDheyAT87yKzUACMu6DsV+HnzmVGN+HhNf4jmy1I6bzkLYs54BmDNKldOJUfWxHEZKgEcbs4u4NoZht7jR+01cV8R5kH1TFimdADiAuB2Vy3zBgEwqBhdlAeD787cxvmTl/ltxcjJ+HsgnHfogqdpGFoYI77aOw1wnUTPRkoKUMvBfuIdFVuR51FQL+cpZq3gTwJMBFVPfjpP8NMl8LJiEK4vMSGDOC3iZ0AtX/kbCAzG4oObuAN9ADWVhUNT3bMzmn3rHnjvnj4FsQ9lWX6iAhMmQeXop9G3Y8D5UKSfV9/pDNTY0+THpX6hhBGbFyV4pLKL3pzYwNzVwR2+uIlA0lcVP7nvVUhotkyH4FOfzj9aqOp8KK1ec+nJx85KUQEDgXup8L7pZOWr6liNF0wB6CwJJbSkSU=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>",
      "assertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
      "keyAlg": "http://www.w3.org/2009/xmlenc11#rsa-oaep",
      "dataAlg": "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
      "digestUri": "http://www.w3.org/2001/04/xmlenc#sha256",
      "mgfUri": "",
      "digestHash": "sha256",
      "mgfHash": "sha1"
    },
    {
      "name": "oaep11-sha256digest-mgfsha256-aes256cbc",
      "xml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_oaep11-sha256digest-mgfsha256-aes256cbc\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion><xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes256-cbc\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"><ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>DcMvm0HHAHDiFZZz2st+kDyiIJSxqB59O/NNA1bbxz5WGx+7yAZ8Ox76mEh7ucLOWqbxtn0XKD4hpYVMZvWkmx9Xeg22qGh6/3fx5SH0H4NR1m7y8GY7mdC0UOSE0iJlDUcfR7FhYvzOKzPsLqUWuu+68d7nPKGEspDO0mhsfiKVbAD9eUyY2Oc431LK+ohHkHRvZxduv2jM7l+DDdqXw/f8U7b9sowINgn23qaRdJvTP4HM33kKGndkMZDnF5vtJstIZykGHus7SbUnU0BnS/NAWJbnmTJYB15gSb2qYXYo6onroQL2ssTgz6PwQ6jUaFZ31p2aES877KQOpi4lJQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>Aw4ZJC86RVBbZnF8h5KdqHilY/9IYIIdsl40d19nvAuXgtvw3qJxeg6GzW2I1OPhaIwYFaTBDQbigI+7P9jpzDg/HTlfXKvCRFvGLh4P7CS8R6RS58mHsxQPqVDsqOexX+o/RpU/G2myLfJU44sV+TK6rsoV6L3vCX37c8cLWWQC0u1z1L8nbUFAc1fBQbGNaRaKmRFL5hf02W8J6alxoEmUuVZIqy6XJmMAwnBFCdZatsHhZaYizT6Ro1tq1VC/wp33KL4v5JqMUcS1df6CYPHt/6E+3UeYBbFeQZKgSzCIEOT2rkP8Ualr7eZeKXWkHlIpwbw3sRpLjoEI85V1MXqx5EeeGOhNA3KExLlqgOaDeNltVnTHOyTbWk3csU8XVyZ2h3DCK0lbe/vc/rhLX1XMntKXuakvDDQFHPFT11Kj5V7uWOEDw1mh9ahLsYDJ1VTeRJ2AxkbVNecVgVGQ4/EdDy6M78cHHo6FVXrDF5c=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>",
      "assertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
      "keyAlg": "http://www.w3.org/2009/xmlenc11#rsa-oaep",
      "dataAlg": "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
      "digestUri": "http://www.w3.org/2001/04/xmlenc#sha256",
      "mgfUri": "http://www.w3.org/2009/xmlenc11#mgf1sha256",
      "digestHash": "sha256",
      "mgfHash": "sha256"
    },
    {
      "name": "oaep-aes128gcm",
      "xml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_oaep-aes128gcm\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion><xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>KF/+3YVkhzh3MUZcWQZ2KokMcn++HcccXCXChfNdYAzt/2Ixo/U6GoSMy1ylJWNgckmelTPbjCWOuM1E4QPUJu0/fkGOdGfAB8PLX/mPt60hTFD7u8veDho7AOSpQ5Vnwd2VOrmQRI8G3I6GJA7/8CKdcVJNMUzV3Wey43CiEIyeUok9csPmHGqNsF8tO8BxaugL7+DK0GytfGntflCRrZFtf2kO9QeAsi78lAgk07uuei9PR1m0eqxuXqpcABFDSS4sjY0rMpat/m/pVTp077RvlnyZvQFWloNUXYFi8vJ0i+1LJJQJx+9s51Pvcz0q+43DVbxG7qut1Y8LR12Saw==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>BxQhLjtIVWJvfImWWVJER/rPFRo24/oAMBrDLCXar6aD/OM5q0BKlG/OOR8yQamHhxyFsCRXCF0LpbA3uHTImhA1iUGj9NqfFIxF8+xnZ36BrEZAzzFKIurcaEzrABuI22107MCgOj0fH9ov/hxS5S6vE2FRRbpMBTKYSg4N0Ce0dhEjjsC33Dpvu0FU/k8V9jMRMTHOhNbyIk6VP+QCxcbx1yH04Do11OY6rsC9Vx5uZq1ubZL3Hj8mgKxGbHJhoGOZ+d8yd5IreAhjDRu6ZypiFMuF0vaQ8H0wkDA9iZxmyzFLOW3XKWnQIOvbs5A3rcaXeHxOS9/Jm6dTbTB9wQfivYu6vcNiE34Xlob7Mq0Q0WFRsjgtpC+fLr0qW+DADpnsICSJ99qVXWzRI7BzMYBlS1Polf+6uzmyJTfADyQ85hwPvgLi5dpqXRFqeM+hweufL0FWSEa/eDHJKxFg3pl0pJKWQOf1FptNRsqt2DwZm6ut20oRNkBzsw==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>",
      "assertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
      "keyAlg": "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
      "dataAlg": "http://www.w3.org/2009/xmlenc11#aes128-gcm",
      "digestUri": "",
      "mgfUri": "",
      "digestHash": "sha1",
      "mgfHash": "sha1"
    },

    {
      "name": "oaep11-aes256gcm",
      "xml": "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp_oaep11-aes256gcm\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" Destination=\"https://sp.example.test/acs\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:EncryptedAssertion><xenc:EncryptedData Type=\"http://www.w3.org/2001/04/xmlenc#Element\" xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes256-gcm\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"><ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>LlnuUnw+3hoohqBiNyAEIah/ET+45kDSqOKTf9iCbT5QIi0AwDUXUMMXolg050enQp6qf58YEYw1UiFuw5H5DXVbNyTdPL1/mW3FMHqwtgV4SCCuTSPYIqwxA7ye2nSPea+gxBcw9WzViqjJMQA6r0Q4Vxkv4M5m4Gl4sHmLnrtW8LDiIojnU2OJ+5hZW0uLwypBsEm39dqpsCvokLuc8hZOvjJCLDlFH9JY3FsdhbeN4l1LH0ByHpv+lLhvsT3PwRIC4HjNw//QTUHyNaaFOqcEaCmo9tV5g/+6IqVAMIL3YK1831fxUcCgFpZwA/W9OC/e8SOmy/BRQlHtcJr6mQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>BxQhLjtIVWJvfImW2BoJ//x64m5WjWfzXoesXaLQMsa8TdKdIAri3LOnpYHphz/PRCQMswl9kbshxGZiT/JkisuPUaQGoTcPHCFRsV7+edsZokhkgShGZGBlxk5Rngs0TvBvzR9ZHV3Npo/KJW2g3fvWsobEriN9PelDUu+r9Hdact23qfhL2JoWQMBB20nS1pw0WnE+fhJV3GiS2vcgAuZJxju+UUJw9PlEGxtENtPrRrymlg+6lS60Ly5QIxkD0sCLGOPltWhu3DALwHqbs6G1Bq6CVD5rKiAIeHPWsgCZKvAvS7WadPD4CV9YMibNb3ngtlKhIweB65j9fpKK6pnciiavqZEB5PAE44o79bCicJuMN22CzQcq1UEJWp6+B60OKemxjZ/QyDirOPNF30FBjtefBR1qr75dlD8HO/87d0BEqEfhaK2l+uiISJIJ/YB1/Jwro3o2PNoZvlTKcRKdIKMSq0zMNl0HCAIICLvK8J9Kgd0Hie0LOw==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion></samlp:Response>",
      "assertionXml": "<saml:Assertion ID=\"_assert_enc_vec\" Version=\"2.0\" IssueInstant=\"2026-12-29T00:00:00Z\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">ada@example.test</saml:NameID></saml:Subject></saml:Assertion>",
      "keyAlg": "http://www.w3.org/2009/xmlenc11#rsa-oaep",
      "dataAlg": "http://www.w3.org/2009/xmlenc11#aes256-gcm",
      "digestUri": "http://www.w3.org/2001/04/xmlenc#sha256",
      "mgfUri": "",
      "digestHash": "sha256",
      "mgfHash": "sha1"
    }
  ]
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
    {
      name: "saml.xml-normalization",
      family: "saml",
      bytes: DATA.normalizationInput,
      parameters: { operation: "xml_c14n" },
      source,
      expected: { canonicalXml: DATA.normalizationCanonicalXml },
    },
    {
      name: "saml.xml-signature-normalized",
      family: "saml",
      bytes: DATA.normalizedSignedXml,
      parameters: {
        operation: "xml_signature",
        certPem: DATA.certPem,
        nowSeconds: DATA.nowSeconds,
      },
      source,
      expected: {
        verified: true,
        signatureValue: DATA.normalizedSignatureValue,
        digestValue: DATA.normalizedDigestValue,
      },
    },
    ...DATA.encryptionVectors.map((entry) => ({
      name: `saml.xml-encryption.${entry.name}`,
      family: "saml" as const,
      bytes: entry.xml,
      parameters: {
        operation: "xml_encryption",
        privateKeyPem: DATA.privateKeyPem,
        encryptedKeyAlgorithm: entry.keyAlg,
        dataAlgorithm: entry.dataAlg,
      },
      source,
      expected: {
        assertionXml: entry.assertionXml,
        encryptedKeyAlgorithm: entry.keyAlg,
        dataAlgorithm: entry.dataAlg,
      },
    })),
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
    const input = vector.bytes.replace(/^\uFEFF/, "");
    const doc = new xmldom.DOMParser().parseFromString(input, "text/xml");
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
    const xml = vector.bytes.replace(/^\uFEFF/, "");
    const doc = new xmldom.DOMParser().parseFromString(xml, "text/xml");
    const signature = doc.getElementsByTagName("ds:Signature")[0];
    if (!signature) throw new Error(`saml signature missing for ${vector.name}`);
    const verifier = new xmlcrypto.SignedXml({
      publicCert: cert,
      signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
      canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
    });
    verifier.loadSignature(signature);
    if (!verifier.checkSignature(xml)) {
      throw new Error(`saml signature verification failed for ${vector.name}`);
    }
    const signatureValue = /<ds:SignatureValue>([^<]+)<\/ds:SignatureValue>/.exec(
      xml,
    )?.[1];
    const digestValue = /<ds:DigestValue>([^<]+)<\/ds:DigestValue>/.exec(
      xml,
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
    const root = parseXml(vector.bytes.replace(/^\uFEFF/, ""));
    const encryptedKey = descendants(root, "EncryptedKey")[0];
    const encryptedData = descendants(root, "EncryptedData")[0];
    if (!encryptedKey || !encryptedData) {
      throw new Error(`saml encrypted assertion missing for ${vector.name}`);
    }
    const keyMethod = directChildren(encryptedKey, "EncryptionMethod")[0];
    const dataMethod = directChildren(encryptedData, "EncryptionMethod")[0];
    const encKeyAlg = keyMethod?.getAttribute?.("Algorithm") ?? "";
    const dataAlg = dataMethod?.getAttribute?.("Algorithm") ?? "";
    const digestMethod = directChildren(keyMethod, "DigestMethod")[0];
    const mgfMethod = directChildren(keyMethod, "MGF")[0];
    const digestUri = digestMethod?.getAttribute?.("Algorithm") ?? "";
    const mgfUri = mgfMethod?.getAttribute?.("Algorithm") ?? "";
    const digestMap: Record<string, string> = {
      "http://www.w3.org/2000/09/xmldsig#sha1": "sha1",
      "http://www.w3.org/2001/04/xmlenc#sha256": "sha256",
      "http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
      "http://www.w3.org/2001/04/xmlenc#sha512": "sha512",
      "": "sha1",
    };
    const mgfMap: Record<string, string> = {
      "http://www.w3.org/2009/xmlenc11#mgf1sha1": "sha1",
      "http://www.w3.org/2009/xmlenc11#mgf1sha256": "sha256",
      "http://www.w3.org/2009/xmlenc11#mgf1sha384": "sha384",
      "http://www.w3.org/2009/xmlenc11#mgf1sha512": "sha512",
      "": "sha1",
    };
    const digestHash = digestMap[digestUri];
    const mgfHash = mgfMap[mgfUri];
    if (!digestHash || !mgfHash) {
      throw new Error(`saml unsupported digest/mgf for ${vector.name}`);
    }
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
    const keyPem = String(vector.parameters.privateKeyPem ?? "");
    let cek: Buffer;
    if (encKeyAlg === "http://www.w3.org/2001/04/xmlenc#rsa-1_5") {
      try {
        cek = privateDecrypt(
          { key: createPrivateKey(keyPem), padding: constants.RSA_PKCS1_PADDING },
          Buffer.from(encKeyCipher, "base64"),
        );
      } catch {
        cek = rsaPrivateDecryptCompat(keyPem, Buffer.from(encKeyCipher, "base64"), "pkcs1");
      }
    } else {
      if (encKeyAlg === "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" && mgfHash !== "sha1") {
        throw new Error(`saml rsa-oaep-mgf1p MGF mismatch for ${vector.name}`);
      }
      try {
        cek = privateDecrypt(
          {
            key: createPrivateKey(keyPem),
            padding: constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: digestHash,
            mgf1Hash: mgfHash,
          } as unknown as Parameters<typeof privateDecrypt>[0],
          Buffer.from(encKeyCipher, "base64"),
        );
      } catch {
        cek = rsaPrivateDecryptCompat(
          keyPem,
          Buffer.from(encKeyCipher, "base64"),
          "oaep",
          digestHash,
          mgfHash,
        );
      }
    }
    const cipherBytes = Buffer.from(dataCipher, "base64");
    let plaintext: string;
    if (dataAlg.endsWith("-cbc")) {
      const keyLen = dataAlg.includes("aes128") ? 16 : dataAlg.includes("aes192") ? 24 : 32;
      if (cek.length !== keyLen) throw new Error(`saml AES key length mismatch for ${vector.name}`);
      const decipher = createDecipheriv(`aes-${keyLen * 8}-cbc`, cek, cipherBytes.subarray(0, 16));
      plaintext = Buffer.concat([
        decipher.update(cipherBytes.subarray(16)),
        decipher.final(),
      ]).toString("utf8");
    } else if (dataAlg.endsWith("-gcm")) {
      const keyLen = dataAlg.includes("aes128") ? 16 : dataAlg.includes("aes192") ? 24 : 32;
      if (cek.length !== keyLen) throw new Error(`saml AES key length mismatch for ${vector.name}`);
      const nonce = cipherBytes.subarray(0, 12);
      const tag = cipherBytes.subarray(cipherBytes.length - 16);
      const decipher = createDecipheriv(`aes-${keyLen * 8}-gcm`, cek, nonce);
      (decipher as unknown as { setAuthTag(value: Buffer): void }).setAuthTag(tag);
      plaintext = Buffer.concat([
        decipher.update(cipherBytes.subarray(12, cipherBytes.length - 16)),
        decipher.final(),
      ]).toString("utf8");
    } else {
      throw new Error(`saml unsupported data algorithm for ${vector.name}`);
    }
    if (plaintext !== expected.assertionXml) {
      throw new Error(`saml encrypted assertion plaintext mismatch for ${vector.name}`);
    }
    return "Node RSA-PKCS1/OAEP + AES-CBC/GCM decrypted assertion matched";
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
