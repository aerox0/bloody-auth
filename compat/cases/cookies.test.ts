import { spawnSync } from "node:child_process";
import { expect, it } from "bun:test";
import { ensureProbe } from "../harness/probes.js";
import { pinnedReference, vectors, type Vector } from "../harness/vectors.js";

type CookieHeaderResult = {
  headerName: string;
  name: string;
  attributes: string;
  hasValue: boolean;
};

type CookieProbeResult = {
  status: string;
  operation: string;
  matched: boolean;
  verified: boolean;
  rejected: boolean;
  structureMatched: boolean;
  errorCode: string;
  headers: CookieHeaderResult[];
};

type CookieAttributesInput = {
  path: string | null;
  domain: string | null;
  secure: boolean;
  httpOnly: boolean;
  sameSite: "strict" | "lax" | "none";
  partitioned: boolean;
  maxAge: number | null;
};

type CookieSettingsInput = {
  secret: string;
  name: string;
  dontRememberName: string;
  securePrefix: string;
  sessionAttributes: CookieAttributesInput;
  dontRememberAttributes: CookieAttributesInput;
};

type SettingsOptions = {
  name?: string;
  dontRememberName?: string;
  securePrefix?: string;
  session?: Partial<CookieAttributesInput>;
  dontRemember?: Partial<CookieAttributesInput>;
};

function makeSettings(
  secret: string,
  options: SettingsOptions = {},
): CookieSettingsInput {
  return {
    secret,
    name: options.name ?? "better-auth.session_token",
    dontRememberName: options.dontRememberName ?? "better-auth.dont_remember",
    securePrefix: options.securePrefix ?? "",
    sessionAttributes: {
      path: "/",
      domain: null,
      secure: false,
      httpOnly: true,
      sameSite: "lax",
      partitioned: false,
      maxAge: 604800,
      ...options.session,
    },
    dontRememberAttributes: {
      path: "/",
      domain: null,
      secure: false,
      httpOnly: true,
      sameSite: "lax",
      partitioned: false,
      maxAge: null,
      ...options.dontRemember,
    },
  };
}

function runProbe(
  probe: string,
  operation: string,
  parameters: Record<string, unknown>,
): CookieProbeResult {
  const run = spawnSync(probe, [], {
    input: JSON.stringify({
      name: operation,
      family: "operation",
      bytes: "",
      parameters: { operation, ...parameters },
      source: "compat/cases/cookies.test.ts",
      expected: {},
    }),
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 1024 * 1024,
  });
  if (run.error) {
    throw new Error(
      `native formats probe could not run at ${probe}: ${run.error.message}`,
    );
  }
  if (run.status !== 0) {
    throw new Error(
      `native formats probe exited with status ${String(run.status)}: ${run.stderr.trim()}`,
    );
  }
  if (run.stderr !== "") {
    throw new Error("native formats probe wrote stderr");
  }
  return JSON.parse(run.stdout.trim()) as CookieProbeResult;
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

function wireFromSetCookie(header: string, cookieName: string): string {
  const pair = header.split(";")[0] ?? "";
  if (!pair.startsWith(`${cookieName}=`)) {
    return "";
  }
  return pair.slice(cookieName.length + 1);
}

async function peerReadCookie(
  reference: Awaited<ReturnType<typeof pinnedReference>>,
  header: string,
  cookieName: string,
  secret: string,
): Promise<string | null> {
  const parsed = reference.betterCall.parseCookies(header.split(";")[0] ?? "");
  const decoded = parsed.get(cookieName);
  if (!decoded) return null;
  const signatureStart = decoded.lastIndexOf(".");
  if (signatureStart < 1) return null;
  const value = decoded.slice(0, signatureStart);
  const signature = decoded.slice(signatureStart + 1);
  if (signature.length !== 44 || !signature.endsWith("=")) return null;
  const expected = await reference.crypto.makeSignature(value, secret);
  return expected === signature ? value : null;
}

function containsSensitive(
  result: CookieProbeResult,
  values: string[],
): boolean {
  const text = JSON.stringify(result);
  return values.some((value) => value.length > 0 && text.includes(value));
}

it("preserves escaped signatures", async () => {
  const reference = await pinnedReference();
  const all = await vectors();
  const signed = all.find((vector) => vector.name === "signed-cookie.plus-signature");
  if (!signed) {
    throw new Error("missing signed-cookie.plus-signature vector");
  }
  const secret = paramString(signed, "secret");
  const cookieName = paramString(signed, "cookieName");
  const token = expectedString(signed, "value");
  const signature = expectedString(signed, "signature");
  const attributes = signed.parameters.attributes;
  if (typeof attributes !== "object" || attributes === null) {
    throw new Error("signed-cookie.plus-signature vector lacks attributes");
  }
  const probe = await ensureProbe("formats");
  const peerHeader = await reference.betterCall.serializeSignedCookie(
    cookieName,
    token,
    secret,
    attributes as Record<string, unknown>,
  );
  const wire = wireFromSetCookie(peerHeader, cookieName);
  expect(wire.length).toBeGreaterThan(0);
  expect(wire.includes("%2B")).toBe(true);
  expect(wire === signed.bytes).toBe(true);

  const signResult = runProbe(probe, "cookie.sign", {
    value: token,
    secret,
    expectedWire: wire,
  });
  expect(signResult.status).toBe("ok");
  expect(signResult.matched).toBe(true);
  expect(containsSensitive(signResult, [token, secret, signature, wire])).toBe(false);

  const peerRead = await peerReadCookie(reference, peerHeader, cookieName, secret);
  const bloodReadResult = runProbe(probe, "cookie.read", {
    wire,
    secret,
    expectedValue: token,
  });
  expect(bloodReadResult.status).toBe("ok");
  expect(bloodReadResult.verified).toBe(true);
  expect(bloodReadResult.matched).toBe(true);
  expect(containsSensitive(bloodReadResult, [token, secret, signature, wire])).toBe(
    false,
  );
  const bloodRead =
    bloodReadResult.verified && bloodReadResult.matched ? token : null;

  const tamperedToken = `${token.slice(0, -1)}${token.endsWith("0") ? "1" : "0"}`;
  const tamperedWire = wire.replace(token, tamperedToken);
  expect(tamperedWire !== wire).toBe(true);
  const tamperedResult = runProbe(probe, "cookie.read", {
    wire: tamperedWire,
    secret,
    expectedValue: token,
  });
  expect(tamperedResult.verified).toBe(false);
  const tamperedRead = tamperedResult.verified ? token : null;
  const tamperedPeer = await peerReadCookie(
    reference,
    `${cookieName}=${tamperedWire}; Path=/`,
    cookieName,
    secret,
  );

  expect([
    peerRead === token,
    bloodRead === token,
    tamperedRead === null,
    tamperedPeer === null,
  ]).toEqual([true, true, true, true]);

  const expireSettings = makeSettings(secret, {
    session: {
      path: "/account",
      domain: "example.test",
      secure: true,
      sameSite: "strict",
    },
    dontRemember: {
      path: "/account",
      domain: "example.test",
      secure: true,
      sameSite: "strict",
    },
  });
  const expireResult = runProbe(probe, "cookie.expire", {
    settings: expireSettings,
  });
  expect(expireResult.status).toBe("ok");
  expect(expireResult.verified).toBe(true);
  expect(expireResult.headers.length).toBe(2);
  const expired = expireResult.headers.map((header) => header.attributes);
  expect(expired.every((header) => header.includes("Max-Age=0"))).toBe(true);
  expect(
    expired.every(
      (header) =>
        header.includes("Path=/account") &&
        header.includes("Domain=example.test") &&
        header.includes("Secure") &&
        header.includes("HttpOnly") &&
        header.includes("SameSite=Strict"),
    ),
  ).toBe(true);
  expect(expireResult.headers.every((header) => !header.hasValue)).toBe(true);
  expect(
    containsSensitive(expireResult, [token, secret, signature, wire]),
  ).toBe(false);
});

it("emits session, marker and expiry headers with original attributes", async () => {
  const probe = await ensureProbe("formats");
  const secret = "synthetic-cookie-lifecycle-secret-0123456789";
  const token = "synthetic-session-token-lifecycle-0001";
  const settings = makeSettings(secret, {
    session: {
      path: "/auth",
      domain: "example.test",
      secure: true,
      sameSite: "strict",
    },
    dontRemember: {
      path: "/auth",
      domain: "example.test",
      secure: true,
      sameSite: "strict",
    },
  });

  const persistent = runProbe(probe, "cookie.session", {
    token,
    settings,
    remember: true,
    hadMarker: false,
  });
  expect(persistent.status).toBe("ok");
  expect(persistent.verified).toBe(true);
  expect(persistent.headers.length).toBe(1);
  expect(persistent.headers[0]?.headerName).toBe("Set-Cookie");
  expect(persistent.headers[0]?.name).toBe("better-auth.session_token");
  expect(persistent.headers[0]?.hasValue).toBe(true);
  expect(persistent.headers[0]?.attributes).toContain("Max-Age=604800");
  expect(persistent.headers[0]?.attributes).toContain("Path=/auth");
  expect(persistent.headers[0]?.attributes).toContain("Domain=example.test");
  expect(persistent.headers[0]?.attributes).toContain("Secure");
  expect(persistent.headers[0]?.attributes).toContain("HttpOnly");
  expect(persistent.headers[0]?.attributes).toContain("SameSite=Strict");
  expect(containsSensitive(persistent, [token, secret])).toBe(false);

  const plain = runProbe(probe, "cookie.session", {
    token,
    settings,
    remember: true,
    hadMarker: false,
    plain: true,
  });
  expect(plain.status).toBe("ok");
  expect(plain.verified).toBe(true);
  expect(plain.headers.length).toBe(1);
  expect(plain.headers[0]?.name).toBe("better-auth.session_token");
  expect(plain.headers[0]?.attributes).toContain("Max-Age=604800");

  const sessionOnly = runProbe(probe, "cookie.session", {
    token,
    settings,
    remember: false,
    hadMarker: false,
  });
  expect(sessionOnly.status).toBe("ok");
  expect(sessionOnly.verified).toBe(true);
  expect(sessionOnly.headers.length).toBe(2);
  expect(sessionOnly.headers[0]?.name).toBe("better-auth.session_token");
  expect(sessionOnly.headers[0]?.hasValue).toBe(true);
  expect(sessionOnly.headers[0]?.attributes.includes("Max-Age=")).toBe(false);
  expect(sessionOnly.headers[1]?.name).toBe("better-auth.dont_remember");
  expect(sessionOnly.headers[1]?.hasValue).toBe(true);
  expect(sessionOnly.headers[1]?.attributes.includes("Max-Age=")).toBe(false);
  expect(sessionOnly.headers[1]?.attributes).toContain("Path=/auth");
  expect(sessionOnly.headers[1]?.attributes).toContain("Domain=example.test");

  const reissued = runProbe(probe, "cookie.session", {
    token,
    settings,
    remember: false,
    hadMarker: true,
  });
  expect(reissued.verified).toBe(true);
  expect(reissued.headers.length).toBe(2);
  expect(reissued.headers[1]?.name).toBe("better-auth.dont_remember");
  expect(reissued.headers[1]?.hasValue).toBe(true);
  expect(reissued.headers[1]?.attributes.includes("Max-Age=")).toBe(false);

  const cleared = runProbe(probe, "cookie.session", {
    token,
    settings,
    remember: true,
    hadMarker: true,
  });
  expect(cleared.status).toBe("ok");
  expect(cleared.verified).toBe(true);
  expect(cleared.headers.length).toBe(2);
  expect(cleared.headers[0]?.name).toBe("better-auth.session_token");
  expect(cleared.headers[0]?.attributes).toContain("Max-Age=604800");
  expect(cleared.headers[1]?.name).toBe("better-auth.dont_remember");
  expect(cleared.headers[1]?.hasValue).toBe(false);
  expect(cleared.headers[1]?.attributes).toContain("Max-Age=0");
  expect(cleared.headers[1]?.attributes).toContain("Path=/auth");
  expect(cleared.headers[1]?.attributes).toContain("Domain=example.test");
  expect(cleared.headers[1]?.attributes).toContain("Secure");
  expect(cleared.headers[1]?.attributes).toContain("SameSite=Strict");
});

it("applies secure prefixes and attribute overrides", async () => {
  const probe = await ensureProbe("formats");
  const secret = "synthetic-cookie-prefix-secret-0123456789";
  const token = "synthetic-session-token-prefix-0001";

  const secure = runProbe(probe, "cookie.session", {
    token,
    settings: makeSettings(secret, {
      securePrefix: "__Secure-",
      session: {
        path: "/app",
        domain: "example.test",
        secure: false,
        httpOnly: false,
        sameSite: "lax",
        maxAge: 120,
      },
      dontRemember: {
        path: "/marker",
        domain: "marker.test",
        secure: false,
        sameSite: "strict",
      },
    }),
    remember: false,
    hadMarker: false,
  });
  expect(secure.status).toBe("ok");
  expect(secure.verified).toBe(true);
  expect(secure.headers.length).toBe(2);
  expect(secure.headers[0]?.name).toBe("__Secure-better-auth.session_token");
  expect(secure.headers[0]?.attributes).toContain("Secure");
  expect(secure.headers[0]?.attributes).toContain("Path=/app");
  expect(secure.headers[0]?.attributes).toContain("Domain=example.test");
  expect(secure.headers[0]?.attributes).toContain("SameSite=Lax");
  expect(secure.headers[0]?.attributes.includes("HttpOnly")).toBe(false);
  expect(secure.headers[0]?.attributes.includes("Max-Age=")).toBe(false);
  expect(secure.headers[1]?.name).toBe("__Secure-better-auth.dont_remember");
  expect(secure.headers[1]?.attributes).toContain("Path=/marker");
  expect(secure.headers[1]?.attributes).toContain("Domain=marker.test");
  expect(secure.headers[1]?.attributes).toContain("SameSite=Strict");
  expect(secure.headers[1]?.attributes).toContain("HttpOnly");
  expect(secure.headers[1]?.attributes).toContain("Secure");

  const host = runProbe(probe, "cookie.session", {
    token,
    settings: makeSettings(secret, {
      securePrefix: "__Host-",
      session: {
        path: "/ignored",
        domain: "example.test",
        secure: false,
        sameSite: "none",
        partitioned: true,
        maxAge: null,
      },
    }),
    remember: true,
    hadMarker: false,
  });
  expect(host.status).toBe("ok");
  expect(host.verified).toBe(true);
  expect(host.headers.length).toBe(1);
  expect(host.headers[0]?.name).toBe("__Host-better-auth.session_token");
  expect(host.headers[0]?.attributes).toContain("Path=/");
  expect(host.headers[0]?.attributes.includes("Domain=")).toBe(false);
  expect(host.headers[0]?.attributes).toContain("Secure");
  expect(host.headers[0]?.attributes).toContain("SameSite=None");
  expect(host.headers[0]?.attributes).toContain("Partitioned");
  expect(host.headers[0]?.attributes.includes("Max-Age=")).toBe(false);

  const customNames = runProbe(probe, "cookie.session", {
    token,
    settings: makeSettings(secret, {
      name: "custom.session",
      dontRememberName: "custom.remember",
      securePrefix: "",
      session: {
        path: "/s",
        domain: null,
        secure: true,
        httpOnly: true,
        sameSite: "none",
        maxAge: 60,
      },
      dontRemember: {
        path: "/d",
        domain: null,
        secure: false,
        sameSite: "none",
        maxAge: 30,
      },
    }),
    remember: false,
    hadMarker: false,
  });
  expect(customNames.verified).toBe(true);
  expect(customNames.headers.length).toBe(2);
  expect(customNames.headers[0]?.name).toBe("custom.session");
  expect(customNames.headers[0]?.attributes).toContain("SameSite=None");
  expect(customNames.headers[0]?.attributes).toContain("Secure");
  expect(customNames.headers[0]?.attributes.includes("Max-Age=")).toBe(false);
  expect(customNames.headers[1]?.name).toBe("custom.remember");
  expect(customNames.headers[1]?.attributes).toContain("Path=/d");
  expect(customNames.headers[1]?.attributes).toContain("SameSite=None");
  expect(customNames.headers[1]?.attributes).toContain("Secure");
  expect(customNames.headers[1]?.attributes).toContain("Max-Age=30");
});

it("round-trips escaped values with the pinned writer", async () => {
  const reference = await pinnedReference();
  const probe = await ensureProbe("formats");
  const secret = "synthetic-cookie-escaping-secret-0123456789";
  const cookieName = "better-auth.session_token";
  const values = [
    "plain-token",
    "token with spaces",
    "token+plus/slash=equals",
    "token.with.dots",
    "token!'()*~-._",
    "tøken-é",
    "semi;colon,comma",
  ];

  for (const value of values) {
    const header = await reference.betterCall.serializeSignedCookie(
      cookieName,
      value,
      secret,
      { path: "/", httpOnly: true, sameSite: "lax", maxAge: 604800 },
    );
    const wire = wireFromSetCookie(header, cookieName);
    expect(wire.length).toBeGreaterThan(0);
    const signResult = runProbe(probe, "cookie.sign", {
      value,
      secret,
      expectedWire: wire,
    });
    expect(signResult.matched).toBe(true);
    const readResult = runProbe(probe, "cookie.read", {
      wire,
      secret,
      expectedValue: value,
    });
    expect(readResult.verified).toBe(true);
    expect(readResult.matched).toBe(true);
    const peerRead = await peerReadCookie(reference, header, cookieName, secret);
    expect(peerRead === value).toBe(true);
  }
});

it("rejects malformed, tampered and double-encoded signed cookies", async () => {
  const reference = await pinnedReference();
  const all = await vectors();
  const signed = all.find((vector) => vector.name === "signed-cookie.plus-signature");
  if (!signed) {
    throw new Error("missing signed-cookie.plus-signature vector");
  }
  const probe = await ensureProbe("formats");
  const secret = paramString(signed, "secret");
  const cookieName = paramString(signed, "cookieName");
  const token = expectedString(signed, "value");
  const signature = expectedString(signed, "signature");
  const wire = signed.bytes;
  const rawDecoded = `${token}.${signature}`;
  const tamperedSignature = `${
    signature[0] === "A" ? "B" : "A"
  }${signature.slice(1)}`;

  const accepted = runProbe(probe, "cookie.read", {
    wire,
    secret,
    expectedValue: token,
  });
  expect(accepted.verified).toBe(true);
  expect(accepted.matched).toBe(true);

  const rawAccepted = runProbe(probe, "cookie.read", {
    wire: rawDecoded,
    secret,
    expectedValue: token,
  });
  expect(rawAccepted.verified).toBe(true);
  expect(rawAccepted.matched).toBe(true);
  expect(
    (await peerReadCookie(
      reference,
      `${cookieName}=${rawDecoded}; Path=/`,
      cookieName,
      secret,
    )) === token,
  ).toBe(true);

  const rejected = [
    "",
    "no-signature-separator",
    `.${signature}`,
    `${token}.`,
    `${token}.${signature.slice(0, -1)}`,
    `${token}.${signature}AAAA`,
    `${token}.${signature.slice(0, -1)}A`,
    `${token}.${tamperedSignature}`,
    `${token.slice(0, -1)}1.${signature}`,
    encodeURIComponent(wire),
    `${wire}%`,
    `${wire.slice(0, -1)}%ZZ`,
  ];
  for (const candidate of rejected) {
    const result = runProbe(probe, "cookie.read", {
      wire: candidate,
      secret,
      expectedValue: token,
    });
    expect(result.status).toBe("ok");
    expect(result.verified).toBe(false);
    expect(result.matched).toBe(false);
    expect(result.rejected).toBe(true);
    const peer = await peerReadCookie(
      reference,
      `${cookieName}=${candidate}; Path=/`,
      cookieName,
      secret,
    );
    expect(peer === null).toBe(true);
  }

  const wrongSecret = runProbe(probe, "cookie.read", {
    wire,
    secret: `${secret}-wrong`,
    expectedValue: token,
  });
  expect(wrongSecret.verified).toBe(false);
  expect(wrongSecret.rejected).toBe(true);
  const wrongPeer = await peerReadCookie(
    reference,
    `${cookieName}=${wire}; Path=/`,
    cookieName,
    `${secret}-wrong`,
  );
  expect(wrongPeer === null).toBe(true);
});
