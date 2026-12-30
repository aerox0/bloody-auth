import { spawnSync } from "node:child_process";
import { createHash, scryptSync } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "bun:test";
import { ensureProbe } from "../harness/probes.js";
import {
  pinnedReference,
  vectors,
  verifyReference,
  type Vector,
  type VectorFamily,
} from "../harness/vectors.js";

const compatRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const formatsPath = resolve(compatRoot, "contracts/formats.json");

const FAMILIES: VectorFamily[] = [
  "password",
  "compact",
  "jwt",
  "jwe",
  "signed-cookie",
  "versioned-encryption",
  "oauth-purpose",
  "saml",
];

const EXPECTED_REFERENCE_VERSIONS = {
  "better-auth": "1.7.31",
  "@better-auth/utils": "0.5.3",
  "better-call": "1.4.6",
  jose: "6.2.3",
  "@noble/hashes": "2.2.0",
  "@noble/ciphers": "2.2.0",
} as const;

type MissingCapability = {
  operation: string;
  plan: string;
  task: string;
};

type FormatContractEntry = {
  family: VectorFamily;
  probeStatus: "compared" | "blocked";
  scope: "fixture-only";
  fixtureInterop: boolean;
  productionInterop: boolean;
  cases: string[];
  source: string;
  productionTask: string;
  availablePrimitives: string[];
  missing: MissingCapability[];
  uncovered: boolean;
};

type FormatsContract = {
  schema: number;
  betterAuth: { version: string; commit: string };
  referenceVersions: Record<string, string>;
  provenance: {
    blood: {
      version: string;
      compilerRevision: string;
      releaseCommit: string;
      storeVintage: string;
      versionOutput: string;
    };
    postgresql: {
      version: string;
      distribution: string;
      image: string;
      digest: string;
    };
  };
  claims: { productionInterop: boolean; fixtureOnly: boolean };
  vectorsSha256: string;
  blood: {
    version: string;
    compilerRevision: string;
    releaseCommit: string;
    storeVintage: string;
    availablePrimitives: Record<string, string>;
    missingPrimitives: Record<string, unknown>;
  };
  formats: FormatContractEntry[];
};

type ScryptParameters = {
  N: number;
  r: number;
  p: number;
  dkLen: number;
};

function byName(all: Vector[], name: string): Vector {
  const found = all.find((vector) => vector.name === name);
  if (!found) {
    throw new Error(`missing vector ${name}`);
  }
  return found;
}

function paramString(vector: Vector, key: string): string {
  const value = vector.parameters[key];
  if (typeof value !== "string") {
    throw new Error(`vector ${vector.name} parameter ${key} is not a string`);
  }
  return value;
}

function expectedString(vector: Vector, key: string): string {
  const value = vector.expected[key];
  if (typeof value !== "string") {
    throw new Error(`vector ${vector.name} expected ${key} is not a string`);
  }
  return value;
}

function scryptParameters(vector: Vector): ScryptParameters {
  const raw = vector.parameters.scrypt;
  if (typeof raw !== "object" || raw === null) {
    throw new Error(`vector ${vector.name} lacks scrypt parameters`);
  }
  const params = raw as Record<string, unknown>;
  const N = params.N;
  const r = params.r;
  const p = params.p;
  const dkLen = params.dkLen;
  if (
    typeof N !== "number" ||
    typeof r !== "number" ||
    typeof p !== "number" ||
    typeof dkLen !== "number"
  ) {
    throw new Error(`vector ${vector.name} has invalid scrypt parameters`);
  }
  return { N, r, p, dkLen };
}

function deriveNodeScrypt(
  password: string,
  salt: string | Buffer,
  params: ScryptParameters,
): string {
  return scryptSync(password.normalize("NFKC"), salt, params.dkLen, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: 128 * params.N * params.r * 2,
  }).toString("hex");
}

function flipLast(value: string): string {
  const last = value.slice(-1);
  return `${value.slice(0, -1)}${last === "A" ? "B" : "A"}`;
}

function mutateExpected(vector: Vector): Vector {
  const mutated = structuredClone(vector);
  switch (vector.family) {
    case "password":
      mutated.expected.verifyFullwidth = !Boolean(mutated.expected.verifyFullwidth);
      break;
    case "compact":
    case "jwt":
    case "signed-cookie":
      mutated.expected.signature = flipLast(String(mutated.expected.signature));
      break;
    case "jwe":
      mutated.expected.kid = flipLast(String(mutated.expected.kid));
      break;
    case "versioned-encryption":
      mutated.expected.plaintext = `${String(mutated.expected.plaintext)}-mismatch`;
      break;
    case "oauth-purpose":
      mutated.expected.keyHex = flipLast(String(mutated.expected.keyHex));
      break;
    case "saml": {
      const operation = String(mutated.parameters.operation ?? "");
      if (operation === "xml_c14n") {
        mutated.expected.canonicalXml = `${String(mutated.expected.canonicalXml)}-mismatch`;
      } else if (operation === "xml_signature") {
        mutated.expected.signatureValue = flipLast(
          String(mutated.expected.signatureValue),
        );
      } else if (operation === "redirect_binding") {
        mutated.expected.xml = `${String(mutated.expected.xml)}<!--mismatch-->`;
      } else if (operation === "xml_encryption") {
        mutated.expected.assertionXml = `${String(mutated.expected.assertionXml)}<!--mismatch-->`;
      } else if (operation === "certificate") {
        mutated.expected.fingerprintSha256 = flipLast(
          String(mutated.expected.fingerprintSha256),
        );
      }
      break;
    }
  }
  return mutated;
}

function runProbe(
  probe: string,
  input: unknown,
): Record<string, unknown> {
  const run = spawnSync(probe, [], {
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 1024 * 1024,
  });
  if (run.error) {
    throw new Error(
      `native formats probe could not run at ${probe}; build it with: blood build bloody_auth_probe.formats -o .blood/formats (${run.error.message})`,
    );
  }
  if (run.status !== 0) {
    throw new Error(
      `native formats probe exited with status ${String(run.status)}: ${run.stderr}`,
    );
  }
  if (run.stderr !== "") {
    throw new Error(`native formats probe wrote stderr: ${run.stderr}`);
  }
  return JSON.parse(run.stdout.trim()) as Record<string, unknown>;
}

function tamperEnvelope(bytes: string): string {
  return `${bytes.slice(0, -1)}${bytes.endsWith("0") ? "1" : "0"}`;
}

it("distinguishes textual salt and normalized input", async () => {
  const reference = await pinnedReference();
  const all = await vectors();
  const textVector = byName(all, "password.text-salt-nfkc");
  const binaryVector = byName(all, "password.binary-salt-control");

  const saltHex = paramString(textVector, "saltHex");
  expect(saltHex).toMatch(/^[0-9a-f]{32}$/);
  expect(paramString(binaryVector, "saltHex")).toBe(saltHex);
  expect(paramString(textVector, "password")).toBe("Ａbc12345");
  expect(paramString(textVector, "saltEncoding")).toBe("text");
  expect(paramString(binaryVector, "saltEncoding")).toBe("binary");

  const params = scryptParameters(textVector);
  expect(params).toEqual({ N: 16384, r: 16, p: 1, dkLen: 64 });

  const textSaltHash = textVector.bytes;
  const binarySaltHash = binaryVector.bytes;
  const asciiHash = `${saltHex}:${deriveNodeScrypt("Abc12345", saltHex, params)}`;

  expect(textSaltHash).toBe(asciiHash);
  expect(binarySaltHash).not.toBe(textSaltHash);
  expect(await reference.password.verifyPassword(textSaltHash, "Ａbc12345")).toBe(true);

  expect(await reference.password.verifyPassword(textSaltHash, "Abc12345")).toBe(true);
  expect(await reference.password.verifyPassword(binarySaltHash, "Ａbc12345")).toBe(false);
  expect(await reference.password.verifyPassword(textSaltHash, "Abc12346")).toBe(false);
  expect(expectedString(textVector, "keyHex")).toBe(textSaltHash.split(":")[1]!);
  expect(expectedString(binaryVector, "keyHex")).toBe(binarySaltHash.split(":")[1]!);
  expect(expectedString(binaryVector, "keyHex")).not.toBe(
    expectedString(textVector, "keyHex"),
  );

  const peerHash = await reference.password.hashPassword("Ａbc12345");
  const [peerSalt, peerKey] = peerHash.split(":");
  if (!peerSalt || !peerKey) {
    throw new Error("pinned password writer returned a malformed hash");
  }
  expect(peerSalt).toMatch(/^[0-9a-f]{32}$/);
  expect(peerKey).toBe(deriveNodeScrypt("Ａbc12345", peerSalt, params));
  expect(await reference.password.verifyPassword(peerHash, "Abc12345")).toBe(true);
  expect(reference.versions["@better-auth/utils"]).toBe("0.5.3");
});

it("verifies pinned upstream vectors and rejects a mismatched reference", async () => {
  const reference = await pinnedReference();
  expect(reference.versions).toEqual(EXPECTED_REFERENCE_VERSIONS);
  expect(reference.pin).toMatchObject({
    commit: "4428f08025f4183537a6c29fc924d994a9f974a1",
    version: "1.7.31",
    lockfileSha256:
      "438ac013c7b69588b8db05c9d12544c7fbd0d30e92cb45fc6694895a1eef6c37",
  });
  for (const path of Object.values(reference.paths)) {
    expect(path.startsWith(`${reference.cloneRoot}${sep}`)).toBe(true);
    expect(path.startsWith(`${compatRoot}${sep}`)).toBe(false);
  }

  const all = await vectors();
  expect(await vectors()).toEqual(all);
  expect(new Set(all.map((vector) => vector.name)).size).toBe(all.length);
  expect(new Set(all.map((vector) => vector.family))).toEqual(new Set(FAMILIES));
  for (const vector of all) {
    expect(vector.bytes.length).toBeGreaterThan(0);
    expect(vector.source.length).toBeGreaterThan(0);
    expect(Object.keys(vector.parameters).length).toBeGreaterThan(0);
    expect(Object.keys(vector.expected).length).toBeGreaterThan(0);
    await expect(verifyReference(vector)).resolves.toMatchObject({
      name: vector.name,
      family: vector.family,
      verified: true,
    });
  }

  const compact = byName(all, "session-cache.compact");
  const compactSecret = paramString(compact, "secret");
  const compactWire = JSON.parse(
    Buffer.from(compact.bytes, "base64url").toString("utf8"),
  ) as { session: unknown; expiresAt: number; signature: string };
  const tamperedCompact = Buffer.from(
    JSON.stringify({
      ...compactWire,
      signature: flipLast(compactWire.signature),
    }),
    "utf8",
  ).toString("base64url");
  const compactContext = {
    context: {
      options: {
        session: { cookieCache: { enabled: true, strategy: "compact" } },
      },
      secretConfig: compactSecret,
      secret: compactSecret,
    },
  };
  expect(
    await reference.cookies.decodeCookieCache(compactContext, tamperedCompact),
  ).toBeNull();

  const jwt = byName(all, "session-cache.jwt");
  expect(
    await reference.crypto.verifyJWT(flipLast(jwt.bytes), paramString(jwt, "secret")),
  ).toBeNull();

  const jwe = byName(all, "session-cache.jwe");
  expect(
    await reference.crypto.symmetricDecodeJWT(
      flipLast(jwe.bytes),
      paramString(jwe, "secret"),
      paramString(jwe, "salt"),
    ),
  ).toBeNull();

  const signed = byName(all, "signed-cookie.plus-signature");
  const signedHeader = await reference.betterCall.serializeSignedCookie(
    paramString(signed, "cookieName"),
    expectedString(signed, "value"),
    paramString(signed, "secret"),
    signed.parameters.attributes as Record<string, unknown>,
  );
  expect(signedHeader).toBe(expectedString(signed, "setCookieHeader"));
  expect(
    await reference.crypto.makeSignature(
      expectedString(signed, "value"),
      paramString(signed, "secret"),
    ),
  ).toBe(expectedString(signed, "signature"));

  const versioned = byName(all, "versioned-encryption.current-v2");
  const keys = versioned.parameters.keys as Record<string, string>;
  const config = {
    keys: new Map(Object.entries(keys).map(([version, value]) => [Number(version), value])),
    currentVersion: Number(versioned.parameters.currentVersion),
  };
  await expect(
    reference.crypto.symmetricDecrypt({
      key: config,
      data: tamperEnvelope(versioned.bytes),
    }),
  ).rejects.toThrow();

  for (const vector of all) {
    await expect(verifyReference(mutateExpected(vector))).rejects.toThrow();
  }
});

it("runs the native probe and records every missing capability", async () => {
  const contract = JSON.parse(await readFile(formatsPath, "utf8")) as FormatsContract;
  expect(contract.betterAuth).toEqual({
    version: "1.7.31",
    commit: "4428f08025f4183537a6c29fc924d994a9f974a1",
  });
  expect(contract.referenceVersions).toEqual(EXPECTED_REFERENCE_VERSIONS);
  expect(contract.claims).toEqual({
    productionInterop: false,
    fixtureOnly: true,
  });
  expect(contract.provenance.postgresql).toEqual({
    version: "16.16",
    distribution: "Debian 16.16-1.pgdg13+1",
    image:
      "postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084",
    digest:
      "sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084",
  });
  const bloodVersionRun = spawnSync("blood", ["--version"], {
    encoding: "utf8",
    timeout: 30_000,
  });
  if (bloodVersionRun.error || bloodVersionRun.status !== 0) {
    throw new Error("blood --version failed while verifying tracked provenance");
  }
  const bloodVersionOutput = bloodVersionRun.stdout.trim();
  expect(bloodVersionOutput).toBe(
    contract.provenance.blood.versionOutput,
  );
  const bloodVersionMatch =
    /^blood\s+(\S+)\s+\((?:#([0-9a-f]+),?\s+)?store vintage #([0-9a-f]+)\)$/.exec(
      bloodVersionOutput,
    );
  expect(bloodVersionMatch?.[1]).toBe(contract.provenance.blood.version);
  expect(bloodVersionMatch?.[2] ?? "").toBe(
    contract.provenance.blood.compilerRevision,
  );
  expect(bloodVersionMatch?.[3]).toBe(contract.provenance.blood.storeVintage);
  expect(contract.provenance.blood.releaseCommit).toBe(
    "c3b7430d145ebedb7248e0b92a86780d14c8c211",
  );
  expect(contract.blood.version).toBe(contract.provenance.blood.version);
  expect(contract.blood.compilerRevision).toBe(
    contract.provenance.blood.compilerRevision,
  );
  expect(contract.blood.releaseCommit).toBe(
    contract.provenance.blood.releaseCommit,
  );
  expect(contract.blood.storeVintage).toBe(
    contract.provenance.blood.storeVintage,
  );
  expect(contract.blood.missingPrimitives).toEqual({});
  expect(contract.blood.availablePrimitives.nfkc_normalization).toBeTruthy();
  expect(contract.blood.availablePrimitives.scrypt_password_kdf).toBeTruthy();

  const all = await vectors();
  const digest = createHash("sha256").update(JSON.stringify(all)).digest("hex");
  expect(contract.vectorsSha256).toBe(digest);
  expect(new Set(contract.formats.map((entry) => entry.family))).toEqual(
    new Set(FAMILIES),
  );
  const passwordEntry = contract.formats.find(
    (entry) => entry.family === "password",
  );
  expect(passwordEntry?.probeStatus).toBe("compared");
  expect(passwordEntry?.fixtureInterop).toBe(true);
  expect(passwordEntry?.productionInterop).toBe(false);
  expect(passwordEntry?.uncovered).toBe(false);
  expect(passwordEntry?.missing).toEqual([]);

  const probePath = await ensureProbe("formats");

  const contractByFamily = new Map(
    contract.formats.map((entry) => [entry.family, entry]),
  );
  for (const entry of contract.formats) {
    expect(entry.cases).toEqual(
      all.filter((vector) => vector.family === entry.family).map((vector) => vector.name),
    );
    expect(entry.scope).toBe("fixture-only");
    expect(entry.productionInterop).toBe(false);
    expect(entry.source.length).toBeGreaterThan(0);
    expect(entry.productionTask).toMatch(/^(02|03|05)\/\d+\.\d+/);
    for (const missing of entry.missing) {
      expect(["02", "03", "05"]).toContain(missing.plan);
      expect(missing.task.startsWith(`${Number(missing.plan)}.`)).toBe(true);
      expect(missing.operation).toMatch(/^[a-z0-9_]+$/);
    }
    if (entry.probeStatus === "blocked") {
      expect(entry.fixtureInterop).toBe(false);
      expect(entry.uncovered).toBe(true);
      expect(entry.missing.length).toBeGreaterThan(0);
    } else {
      expect(entry.fixtureInterop).toBe(true);
      expect(entry.uncovered).toBe(false);
      expect(entry.missing).toEqual([]);
    }
  }

  for (const vector of all) {
    const entry = contractByFamily.get(vector.family);
    if (!entry) {
      throw new Error(`contract lacks family ${vector.family}`);
    }
    const result = runProbe(probePath, vector);
    expect(result.name).toBe(vector.name);
    expect(result.family).toBe(vector.family);
    expect(result.status).toBe(entry.probeStatus);
    expect(result.missing).toEqual(entry.missing.map((missing) => missing.operation));
    const expectedTasks = [
      ...new Set(entry.missing.map((missing) => missing.task)),
    ];
    expect(result.tasks).toEqual(expectedTasks);
    expect(new Set(result.tasks as string[]).size).toBe(
      (result.tasks as string[]).length,
    );
    if (entry.probeStatus === "compared") {
      expect(result.matched).toBe(true);
      if (vector.family === "password") {
        expect(result.keyMatched).toBe(true);
        expect(result.structureMatched).toBe(true);
        expect(result.verified).toBe(true);
        if (paramString(vector, "saltEncoding") === "text") {
          expect(result.computedKeyHex).toBe(expectedString(vector, "keyHex"));
        } else {
          expect(result.computedKeyHex).not.toBe(
            expectedString(vector, "keyHex"),
          );
        }
      } else if (
        vector.family === "versioned-encryption" ||
        vector.family === "oauth-purpose"
      ) {
        expect(result.keyMatched).toBe(true);
        expect(result.structureMatched).toBe(true);
        expect(result.computedKeyHex).toBe(expectedString(vector, "keyHex"));
        expect(result.computedPayload).toBe(expectedString(vector, "plaintext"));
      } else if (vector.family === "jwe") {
        expect(result.keyMatched).toBe(true);
        expect(result.structureMatched).toBe(true);
        expect(result.computedKeyHex).toBe(
          expectedString(vector, "encryptionSecretHex"),
        );
        expect(result.computedPayload).toBe(expectedString(vector, "payloadJson"));
        expect(result.computedValue).toBe(expectedString(vector, "kid"));
      } else if (vector.family === "saml") {
        expect(result.verified).toBe(true);
        expect(result.structureMatched).toBe(true);
      } else {
        expect(result.computedSignature).toBe(expectedString(vector, "signature"));
      }
      if (vector.family === "compact" || vector.family === "jwt") {
        expect(result.computedPayload).toBe(expectedString(vector, "payloadJson"));
      }
      if (vector.family === "signed-cookie") {
        expect(result.computedValue).toBe(expectedString(vector, "value"));
      }
    } else {
      expect(result.matched).toBe(false);
      expect(entry.fixtureInterop).toBe(false);
      expect(entry.productionInterop).toBe(false);
      if (vector.family === "password") {
        expect(result.keyMatched).toBe(false);
        expect(result.missing).toEqual(
          expect.arrayContaining(["nfkc_normalization", "scrypt_password_kdf"]),
        );
        expect(result.tasks).toEqual(expect.arrayContaining(["2.1", "2.2"]));
      }
    }
  }

  for (const name of [
    "session-cache.compact",
    "session-cache.jwt",
    "session-cache.jwe",
    "signed-cookie.plus-signature",
    "versioned-encryption.current-v2",
    "versioned-encryption.rotated-v1",
    "oauth-purpose.state-cookie",
    "oauth-purpose.link-session-token",
    "saml.xml-exc-c14n",
    "saml.xml-signature",
    "saml.redirect-binding",
    "saml.xml-encryption",
    "saml.certificate",
    "saml.xml-normalization",
    "saml.xml-signature-normalized",
    "saml.xml-encryption.rsa15-aes128cbc",
    "saml.xml-encryption.oaep-default-aes192cbc",
    "saml.xml-encryption.oaep-sha256digest-aes256cbc",
    "saml.xml-encryption.oaep11-sha256digest-mgfdefault-aes256cbc",
    "saml.xml-encryption.oaep11-sha256digest-mgfsha256-aes256cbc",
    "saml.xml-encryption.oaep-aes128gcm",
    "saml.xml-encryption.oaep11-aes256gcm",
  ]) {
    const vector = byName(all, name);
    const result = runProbe(probePath, mutateExpected(vector));
    expect(result.status).toBe("compared");
    expect(result.matched).toBe(false);
  }

  const mutatedPurpose = structuredClone(byName(all, "oauth-purpose.state-cookie"));
  mutatedPurpose.expected.keyHex = flipLast(String(mutatedPurpose.expected.keyHex));
  const mutatedPurposeResult = runProbe(probePath, mutatedPurpose);
  expect(mutatedPurposeResult.status).toBe("compared");
  expect(mutatedPurposeResult.matched).toBe(false);
  expect(mutatedPurposeResult.keyMatched).toBe(false);

  const tamperedEnvelope = structuredClone(
    byName(all, "versioned-encryption.current-v2"),
  );
  tamperedEnvelope.bytes = tamperEnvelope(tamperedEnvelope.bytes);
  const tamperedEnvelopeResult = runProbe(probePath, tamperedEnvelope);
  expect(tamperedEnvelopeResult.status).toBe("compared");
  expect(tamperedEnvelopeResult.matched).toBe(false);

  const tamperedJwe = structuredClone(byName(all, "session-cache.jwe"));
  tamperedJwe.bytes = flipLast(tamperedJwe.bytes);
  const tamperedJweResult = runProbe(probePath, tamperedJwe);
  expect(tamperedJweResult.status).toBe("compared");
  expect(tamperedJweResult.matched).toBe(false);

  const tamperedSaml = structuredClone(byName(all, "saml.xml-signature"));
  tamperedSaml.bytes = tamperedSaml.bytes.replace(
    "ada@example.test",
    "eve@example.test",
  );
  const tamperedSamlResult = runProbe(probePath, tamperedSaml);
  expect(tamperedSamlResult.status).toBe("compared");
  expect(tamperedSamlResult.matched).toBe(false);
  expect(tamperedSamlResult.verified).toBe(false);
});
