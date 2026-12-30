import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { renderBloodHostConfig } from "../harness/blood.js";
import { closeDatabaseFixture } from "../harness/database.js";
import {
  htmlEscape,
  percentEncode,
} from "../harness/delivery.js";
import {
  generateDeliveryCertificates,
  startDeliverySink,
  type DeliveryCertificates,
  type DeliverySink,
} from "../harness/delivery-sink.js";
import { runPair, scenario, type Pair } from "../harness/pair.js";
import {
  referenceProfile,
  type Profile,
} from "../harness/profile.js";
import { ensureBloodHosts } from "../harness/probes.js";
import { record } from "../harness/trace.js";
import {
  DELIVERY_EMAIL_EFFECT,
  DELIVERY_ENV,
  DELIVERY_FAILURE_ENV,
  DELIVERY_SMS_EFFECT,
  DELIVERY_TEMPLATE_EMAIL,
  DELIVERY_TEMPLATE_SMS,
  DELIVERY_TIMEOUT_ENV,
  deliveryFailureProfile,
  deliveryProfile,
  deliveryTimeoutProfile,
} from "../profiles/delivery.js";

let mainCerts: DeliveryCertificates | null = null;
let mainSink: DeliverySink | null = null;
let mainEmailToken = "";
let mainSmsToken = "";

function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function setEnv(values: Record<string, string>): () => void {
  const previous = new Map<string, string | undefined>();
  for (const [key, value] of Object.entries(values)) {
    previous.set(key, process.env[key]);
    process.env[key] = value;
  }
  return () => {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function emailMessage(suffix: string, overrides: Record<string, unknown> = {}) {
  const link = `https://app.example.test/verify?token=tok+${suffix}&x=1`;
  return {
    channel: "email",
    recipient: `recipient-${suffix}@example.test`,
    template: DELIVERY_TEMPLATE_EMAIL,
    variables: {
      name: `Ada <script> & "quoted" 'x' ${suffix}`,
      token: `tok+${suffix}/with?chars=1&more`,
      link,
    },
    ...overrides,
  };
}

function smsMessage(suffix: string, overrides: Record<string, unknown> = {}) {
  const link = `https://app.example.test/sms?t=${suffix}&u=2`;
  return {
    channel: "sms",
    recipient: `+1555${suffix.replace(/[^0-9]/g, "").slice(0, 7) || "0101010"}`,
    template: DELIVERY_TEMPLATE_SMS,
    variables: {
      name: `Sms <b> & "quoted" ${suffix}`,
      code: `12"3'4&${suffix}`,
      token: `sms+${suffix}/token?x=2`,
      link,
    },
    ...overrides,
  };
}

function forbiddenValues(
  s: Pair,
  extra: readonly string[] = [],
): string[] {
  const values = new Set<string>([
    s.profile.keys.secret,
    mainEmailToken,
    mainSmsToken,
    mainSink?.url ?? "",
    mainCerts?.caPath ?? "",
    ...extra,
  ]);
  const url = s.db.options.connectionString;
  if (url) {
    values.add(url);
    try {
      const parsed = new URL(url);
      if (parsed.password) values.add(parsed.password);
    } catch {
      // Fixture URL is valid on normal runs.
    }
  }
  return [...values].filter((value) => value.length > 0);
}

async function expectSafeFailure(
  promise: Promise<unknown>,
  forbidden: readonly string[],
): Promise<Error> {
  const error = await promise.then(
    () => null,
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(Error);
  const failure = error as Error;
  const text = `${failure.name}: ${failure.message}`;
  for (const value of forbidden) {
    expect(text).not.toContain(value);
  }
  return failure;
}

async function waitForDeliveryEffects(
  s: Pair,
  expected: number,
  timeoutMs = 3000,
): Promise<Awaited<ReturnType<typeof record>>> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const trace = await record(s);
    if (trace.effects.deliveries.length >= expected) return trace;
    if (Date.now() > deadline) {
      expect(trace.effects.deliveries.length).toBeGreaterThanOrEqual(expected);
      return trace;
    }
    await sleep(20);
  }
}

function expectedEmailReceipt(suffix: string) {
  const message = emailMessage(suffix);
  const token = message.variables.token;
  const link = message.variables.link;
  return {
    recipient: message.recipient,
    body: `Hello ${htmlEscape(message.variables.name)}, verify ${percentEncode(link)}`,
    link: `https://example.test/verify?token=${percentEncode(token)}`,
  };
}

function expectedSmsReceipt(suffix: string) {
  const message = smsMessage(suffix);
  const token = message.variables.token;
  const link = message.variables.link;
  return {
    recipient: message.recipient,
    body: `Code for ${htmlEscape(message.variables.name)}: ${htmlEscape(message.variables.code)} (${percentEncode(link)})`,
    link: `https://example.test/sms?token=${percentEncode(token)}`,
  };
}

async function installRetryTrigger(
  pool: Pool,
  suffix: string,
  marker: string,
): Promise<{ cleanup(): Promise<void>; sequence: string }> {
  const fn = `delivery_retry_fn_${suffix}`;
  const trg = `delivery_retry_trg_${suffix}`;
  const seq = `delivery_retry_seq_${suffix}`;
  await pool.query(`CREATE SEQUENCE public.${quoteIdent(seq)}`);
  await pool.query(
    `CREATE OR REPLACE FUNCTION public.${quoteIdent(fn)}()
     RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN
       IF nextval('public.${quoteIdent(seq)}') <= 1 THEN
         RAISE EXCEPTION 'synthetic delivery retry' USING ERRCODE = '40001';
       END IF;
       RETURN NEW;
     END
     $$`,
  );
  await pool.query(
    `CREATE TRIGGER ${quoteIdent(trg)}
     BEFORE INSERT ON public.${quoteIdent("verification")}
     FOR EACH ROW WHEN (NEW.${quoteIdent("value")} = '${marker}')
     EXECUTE FUNCTION public.${quoteIdent(fn)}()`,
  );
  return {
    sequence: seq,
    async cleanup() {
      await pool
        .query(
          `DROP TRIGGER IF EXISTS ${quoteIdent(trg)} ON public.${quoteIdent("verification")}`,
        )
        .catch(() => {});
      await pool
        .query(`DROP FUNCTION IF EXISTS public.${quoteIdent(fn)}()`)
        .catch(() => {});
      await pool
        .query(`DROP SEQUENCE IF EXISTS public.${quoteIdent(seq)}`)
        .catch(() => {});
      await pool
        .query(
          `DELETE FROM public.${quoteIdent("verification")} WHERE ${quoteIdent("id")} = $1`,
          [marker],
        )
        .catch(() => {});
    },
  };
}

async function verificationRowCount(pool: Pool, id: string): Promise<number> {
  const result = await pool.query<{ n: number }>(
    `SELECT COUNT(*)::int AS n FROM public.${quoteIdent("verification")} WHERE ${quoteIdent("id")} = $1`,
    [id],
  );
  return result.rows[0]!.n;
}

async function sequenceValue(pool: Pool, sequence: string): Promise<number> {
  const result = await pool.query<{ value: string }>(
    `SELECT last_value::text AS value FROM public.${quoteIdent(sequence)}`,
  );
  return Number(result.rows[0]?.value);
}

async function runProcess(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(binary, [...args], { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.once("error", reject);
    child.once("exit", (code) => resolve({ code, stdout, stderr }));
  });
}

beforeAll(async () => {
  mainCerts = await generateDeliveryCertificates();
  mainEmailToken = randomBytes(24).toString("hex");
  mainSmsToken = randomBytes(24).toString("hex");
  mainSink = await startDeliverySink({
    certPem: mainCerts.serverCertPem,
    keyPem: mainCerts.serverKeyPem,
    tokens: { email: mainEmailToken, sms: mainSmsToken },
  });
  process.env[DELIVERY_ENV.emailUrl] = `${mainSink.url}/email`;
  process.env[DELIVERY_ENV.smsUrl] = `${mainSink.url}/sms`;
  process.env[DELIVERY_ENV.emailToken] = mainEmailToken;
  process.env[DELIVERY_ENV.smsToken] = mainSmsToken;
  process.env[DELIVERY_ENV.trustRoots] = mainCerts.caPath;
});

afterAll(async () => {
  const errors: unknown[] = [];
  for (const key of Object.values(DELIVERY_ENV)) {
    delete process.env[key];
  }
  if (mainSink) {
    try {
      await mainSink.close();
    } catch (error) {
      errors.push(error);
    }
  }
  if (mainCerts) {
    try {
      await mainCerts.close();
    } catch (error) {
      errors.push(error);
    }
  }
  try {
    await closeDatabaseFixture();
  } catch (error) {
    errors.push(error);
  }
  if (errors.length > 0) throw errors[0];
});

scenario("delivery", async (s) => {
  const sink = mainSink!;
  const suffix = randomBytes(5).toString("hex");
  const forbidden = forbiddenValues(s, [
    emailMessage(suffix).recipient,
    smsMessage(suffix).recipient,
    emailMessage(suffix).variables.token,
    smsMessage(suffix).variables.token,
  ]);

  try {
    // Private probe operations are never mounted on the public listener.
    for (const operation of ["delivery.deliver", "delivery.transaction"]) {
      for (const side of [s.a, s.b]) {
        const response = await side.request(`/${operation}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            origin: s.profile.origin,
          },
          body: JSON.stringify({}),
        });
        expect(response.status).toBe(404);
        await response.text();
      }
    }

    // Pass 1: email on A, SMS on B. Both sides must deliver through real
    // authenticated HTTPS JSON POSTs with escaped template output.
    sink.clearCounters();
    const email1 = emailMessage(`${suffix}-a`);
    const sms1 = smsMessage(`${suffix}-b`);
    const emailResult = await s.a.direct("delivery.deliver", email1);
    const smsResult = await s.b.direct("delivery.deliver", sms1);
    expect(emailResult).toEqual({
      delivered: true,
      channel: "email",
      template: DELIVERY_TEMPLATE_EMAIL,
    });
    expect(smsResult).toEqual({
      delivered: true,
      channel: "sms",
      template: DELIVERY_TEMPLATE_SMS,
    });
    expect(JSON.stringify([emailResult, smsResult])).not.toContain(
      email1.recipient,
    );
    expect(JSON.stringify([emailResult, smsResult])).not.toContain(
      sms1.recipient,
    );
    expect(sink.receipts.map((receipt) => receipt.channel)).toEqual([
      "email",
      "sms",
    ]);
    expect(sink.redirectedRequests).toBe(0);
    const expectedEmail = expectedEmailReceipt(`${suffix}-a`);
    const expectedSms = expectedSmsReceipt(`${suffix}-b`);
    expect(sink.receipts[0]).toMatchObject({
      channel: "email",
      recipient: email1.recipient,
      template: DELIVERY_TEMPLATE_EMAIL,
      body: expectedEmail.body,
      link: expectedEmail.link,
      authorized: true,
    });
    expect(sink.receipts[1]).toMatchObject({
      channel: "sms",
      recipient: sms1.recipient,
      template: DELIVERY_TEMPLATE_SMS,
      body: expectedSms.body,
      link: expectedSms.link,
      authorized: true,
    });
    const firstEffects = await waitForDeliveryEffects(s, 2);
    expect(
      firstEffects.effects.deliveries.map((effect) => ({
        name: effect.name,
        channel: effect.channel,
        peer: effect.peer,
        target: effect.target,
        url: effect.url,
        template: (effect.data as { template?: string } | undefined)?.template,
      })),
    ).toEqual([
      {
        name: DELIVERY_EMAIL_EFFECT,
        channel: "email",
        peer: "a",
        target: email1.recipient,
        url: expectedEmail.link,
        template: DELIVERY_TEMPLATE_EMAIL,
      },
      {
        name: DELIVERY_SMS_EFFECT,
        channel: "sms",
        peer: "b",
        target: sms1.recipient,
        url: expectedSms.link,
        template: DELIVERY_TEMPLATE_SMS,
      },
    ]);

    // Pass 2: swap sides so both sides deliver both channels in every pairing.
    sink.clearReceipts();
    const email2 = emailMessage(`${suffix}-b`);
    const sms2 = smsMessage(`${suffix}-a`);
    await s.b.direct("delivery.deliver", email2);
    await s.a.direct("delivery.deliver", sms2);
    expect(sink.receipts.map((receipt) => receipt.channel)).toEqual([
      "email",
      "sms",
    ]);
    expect(sink.redirectedRequests).toBe(0);
    expect(sink.receipts[0]).toMatchObject({
      channel: "email",
      recipient: email2.recipient,
      body: expectedEmailReceipt(`${suffix}-b`).body,
      link: expectedEmailReceipt(`${suffix}-b`).link,
    });
    expect(sink.receipts[1]).toMatchObject({
      channel: "sms",
      recipient: sms2.recipient,
      body: expectedSmsReceipt(`${suffix}-a`).body,
      link: expectedSmsReceipt(`${suffix}-a`).link,
    });
    const secondEffects = await waitForDeliveryEffects(s, 4);
    expect(secondEffects.effects.deliveries).toHaveLength(4);
    expect(
      secondEffects.effects.deliveries.slice(2).map((effect) => ({
        name: effect.name,
        channel: effect.channel,
        peer: effect.peer,
        target: effect.target,
      })),
    ).toEqual([
      {
        name: DELIVERY_EMAIL_EFFECT,
        channel: "email",
        peer: "b",
        target: email2.recipient,
      },
      {
        name: DELIVERY_SMS_EFFECT,
        channel: "sms",
        peer: "a",
        target: sms2.recipient,
      },
    ]);

    // Invalid messages are rejected with sanitized errors and no side effects.
    const receiptCount = sink.receipts.length;
    const effectCount = secondEffects.effects.deliveries.length;
    const sensitiveRecipient = `sensitive-recipient-${suffix}@example.test`;
    const sensitiveBody = `sensitive-body-${suffix}`;
    const invalid = await expectSafeFailure(
      s.a.direct("delivery.deliver", {
        channel: "email",
        recipient: `${sensitiveRecipient}\r\nInjected: yes`,
        template: DELIVERY_TEMPLATE_EMAIL,
        variables: {
          name: sensitiveBody,
          token: sensitiveBody,
          link: sensitiveBody,
        },
      }),
      [...forbidden, sensitiveRecipient, sensitiveBody],
    );
    expect(invalid.name).toBe("delivery_invalid_message");
    const unknownTemplate = await expectSafeFailure(
      s.b.direct("delivery.deliver", {
        channel: "sms",
        recipient: sensitiveRecipient,
        template: "missing.template",
        variables: { name: sensitiveBody, code: "1", token: "x", link: "x" },
      }),
      [...forbidden, sensitiveRecipient, sensitiveBody],
    );
    expect(unknownTemplate.name).toBe("delivery_invalid_template");
    const missingVariable = await expectSafeFailure(
      s.a.direct("delivery.deliver", {
        channel: "email",
        recipient: sensitiveRecipient,
        template: DELIVERY_TEMPLATE_EMAIL,
        variables: { token: "x", link: "x" },
      }),
      [...forbidden, sensitiveRecipient, sensitiveBody],
    );
    expect(missingVariable.name).toBe("delivery_invalid_message");
    const channelMismatch = await expectSafeFailure(
      s.b.direct("delivery.deliver", {
        channel: "sms",
        recipient: sensitiveRecipient,
        template: DELIVERY_TEMPLATE_EMAIL,
        variables: { name: sensitiveBody, token: "x", link: "x" },
      }),
      [...forbidden, sensitiveRecipient, sensitiveBody],
    );
    expect(channelMismatch.name).toBe("delivery_invalid_template");
    expect(sink.receipts).toHaveLength(receiptCount);
    expect((await record(s)).effects.deliveries).toHaveLength(effectCount);

    // One receipt through a real database retry: the first attempt aborts
    // with SQLSTATE 40001, the retried attempt commits, and exactly one
    // delivery and one delivery effect happen after commit.
    const retrySuffix = `${suffix}-retry`;
    const retryMarker = `delivery-retry-${retrySuffix}`;
    const retry = await installRetryTrigger(s.db, retrySuffix, retryMarker);
    try {
      sink.clearReceipts();
      const retryMessage = emailMessage(`${suffix}-retry`);
      const retryResult = await s.a.direct("delivery.transaction", {
        ...retryMessage,
        mode: "retry",
        marker: retryMarker,
        attempts: 3,
      });
      expect(retryResult).toEqual({
        delivered: true,
        channel: "email",
        template: DELIVERY_TEMPLATE_EMAIL,
      });
      expect(sink.receipts.map((receipt) => receipt.channel)).toEqual([
        "email",
      ]);
      expect(sink.receipts[0]).toMatchObject({
        recipient: retryMessage.recipient,
        body: expectedEmailReceipt(`${suffix}-retry`).body,
        link: expectedEmailReceipt(`${suffix}-retry`).link,
      });
      expect(await verificationRowCount(s.db, retryMarker)).toBe(1);
      expect(await sequenceValue(s.db, retry.sequence)).toBe(2);
      const retryEffects = await waitForDeliveryEffects(s, 5);
      expect(retryEffects.effects.deliveries).toHaveLength(5);
      expect(retryEffects.effects.deliveries[4]).toMatchObject({
        name: DELIVERY_EMAIL_EFFECT,
        channel: "email",
        peer: "a",
        target: retryMessage.recipient,
      });
    } finally {
      await retry.cleanup();
    }

    // Rollback and hook veto produce no row, no receipt and no effect.
    sink.clearReceipts();
    const rollbackMarker = `delivery-rollback-${suffix}`;
    const rollbackFailure = await expectSafeFailure(
      s.b.direct("delivery.transaction", {
        ...emailMessage(`${suffix}-rollback`),
        mode: "rollback",
        marker: rollbackMarker,
        attempts: 3,
      }),
      forbidden,
    );
    expect(rollbackFailure.name).toBe("delivery_transaction_failed");
    expect(await verificationRowCount(s.db, rollbackMarker)).toBe(0);
    expect(sink.receipts).toHaveLength(0);

    const vetoMarker = `delivery-veto-${suffix}`;
    const vetoFailure = await expectSafeFailure(
      s.a.direct("delivery.transaction", {
        ...smsMessage(`${suffix}-veto`),
        mode: "veto",
        marker: vetoMarker,
        veto: true,
        attempts: 3,
      }),
      forbidden,
    );
    expect(vetoFailure.name).toBe("delivery_transaction_failed");
    expect(await verificationRowCount(s.db, vetoMarker)).toBe(0);
    expect(sink.receipts).toHaveLength(0);
    expect((await record(s)).effects.deliveries).toHaveLength(5);
    expect(sink.redirectedRequests).toBe(0);
  } finally {
    await s.db
      .query(
        `DELETE FROM public.${quoteIdent("verification")} WHERE ${quoteIdent("id")} LIKE 'delivery-%'`,
      )
      .catch(() => {});
  }
});

describe("delivery failures", () => {
  it(
    "redirects are refused and 503 responses are sanitized",
    async () => {
      const certs = await generateDeliveryCertificates();
      const emailToken = randomBytes(24).toString("hex");
      const smsToken = randomBytes(24).toString("hex");
      const redirectSink = await startDeliverySink({
        certPem: certs.serverCertPem,
        keyPem: certs.serverKeyPem,
        tokens: { email: emailToken, sms: smsToken },
        behavior: "redirect",
      });
      const statusSink = await startDeliverySink({
        certPem: certs.serverCertPem,
        keyPem: certs.serverKeyPem,
        tokens: { email: emailToken, sms: smsToken },
        behavior: "status503",
      });
      const restore = setEnv({
        [DELIVERY_FAILURE_ENV.emailUrl]: `${redirectSink.url}/email`,
        [DELIVERY_FAILURE_ENV.smsUrl]: `${statusSink.url}/sms`,
        [DELIVERY_FAILURE_ENV.emailToken]: emailToken,
        [DELIVERY_FAILURE_ENV.smsToken]: smsToken,
        [DELIVERY_FAILURE_ENV.trustRoots]: certs.caPath,
      });
      try {
        await runPair(deliveryFailureProfile, async (s) => {
          const suffix = randomBytes(5).toString("hex");
          const email = emailMessage(`${suffix}-redirect`);
          const sms = smsMessage(`${suffix}-503`);
          const forbidden = [
            email.recipient,
            sms.recipient,
            email.variables.token,
            sms.variables.token,
            email.variables.name,
            sms.variables.code,
            emailToken,
            smsToken,
            redirectSink.url,
            statusSink.url,
            certs.caPath,
            s.profile.keys.secret,
          ];
          const beforeEffects = (await record(s)).effects.deliveries.length;
          const redirectFailure = await expectSafeFailure(
            s.a.direct("delivery.deliver", email),
            forbidden,
          );
          expect(redirectFailure.name).toBe("delivery_redirect_refused");
          const statusFailure = await expectSafeFailure(
            s.b.direct("delivery.deliver", sms),
            forbidden,
          );
          expect(statusFailure.name).toBe("delivery_provider_error");
          const redirectFailureB = await expectSafeFailure(
            s.b.direct("delivery.deliver", email),
            forbidden,
          );
          expect(redirectFailureB.name).toBe("delivery_redirect_refused");
          const statusFailureA = await expectSafeFailure(
            s.a.direct("delivery.deliver", sms),
            forbidden,
          );
          expect(statusFailureA.name).toBe("delivery_provider_error");
          expect(redirectSink.receipts).toHaveLength(0);
          expect(statusSink.receipts).toHaveLength(0);
          expect(redirectSink.redirectedRequests).toBe(0);
          expect(statusSink.redirectedRequests).toBe(0);
          expect((await record(s)).effects.deliveries).toHaveLength(
            beforeEffects,
          );
        });
      } finally {
        restore();
        await redirectSink.close().catch(() => {});
        await statusSink.close().catch(() => {});
        await certs.close().catch(() => {});
      }
    },
    { timeout: 600_000 },
  );

  it(
    "timeouts are bounded and invalid certificates are rejected",
    async () => {
      const certs = await generateDeliveryCertificates();
      const emailToken = randomBytes(24).toString("hex");
      const smsToken = randomBytes(24).toString("hex");
      const timeoutSink = await startDeliverySink({
        certPem: certs.serverCertPem,
        keyPem: certs.serverKeyPem,
        tokens: { email: emailToken, sms: smsToken },
        behavior: "timeout",
      });
      const badCertSink = await startDeliverySink({
        certPem: certs.untrustedCertPem,
        keyPem: certs.untrustedKeyPem,
        tokens: { email: emailToken, sms: smsToken },
        behavior: "success",
      });
      const restore = setEnv({
        [DELIVERY_TIMEOUT_ENV.emailUrl]: `${timeoutSink.url}/email`,
        [DELIVERY_TIMEOUT_ENV.smsUrl]: `${badCertSink.url}/sms`,
        [DELIVERY_TIMEOUT_ENV.emailToken]: emailToken,
        [DELIVERY_TIMEOUT_ENV.smsToken]: smsToken,
        [DELIVERY_TIMEOUT_ENV.trustRoots]: certs.caPath,
      });
      try {
        await runPair(deliveryTimeoutProfile, async (s) => {
          const suffix = randomBytes(5).toString("hex");
          const email = emailMessage(`${suffix}-timeout`);
          const sms = smsMessage(`${suffix}-cert`);
          const forbidden = [
            email.recipient,
            sms.recipient,
            email.variables.token,
            sms.variables.token,
            email.variables.name,
            sms.variables.code,
            emailToken,
            smsToken,
            timeoutSink.url,
            badCertSink.url,
            certs.caPath,
            s.profile.keys.secret,
          ];
          const beforeEffects = (await record(s)).effects.deliveries.length;
          const started = Date.now();
          const timeoutFailure = await expectSafeFailure(
            s.a.direct("delivery.deliver", email),
            forbidden,
          );
          const elapsed = Date.now() - started;
          expect(timeoutFailure.name).toBe("delivery_timeout");
          expect(elapsed).toBeLessThan(5000);
          const certFailure = await expectSafeFailure(
            s.a.direct("delivery.deliver", sms),
            forbidden,
          );
          expect(certFailure.name).toBe("delivery_tls_failed");
          const timeoutFailureB = await expectSafeFailure(
            s.b.direct("delivery.deliver", email),
            forbidden,
          );
          expect(timeoutFailureB.name).toBe("delivery_timeout");
          const certFailureB = await expectSafeFailure(
            s.b.direct("delivery.deliver", sms),
            forbidden,
          );
          expect(certFailureB.name).toBe("delivery_tls_failed");
          expect(timeoutSink.receipts).toHaveLength(0);
          expect(badCertSink.receipts).toHaveLength(0);
          expect(badCertSink.attempts).toBe(0);
          expect((await record(s)).effects.deliveries).toHaveLength(
            beforeEffects,
          );
        });
      } finally {
        restore();
        await timeoutSink.close().catch(() => {});
        await badCertSink.close().catch(() => {});
        await certs.close().catch(() => {});
      }
    },
    { timeout: 600_000 },
  );
});

describe("delivery profile and host mapping", () => {
  it("maps matched delivery settings and rejects unsupported fixtures", () => {
    const reference = referenceProfile(deliveryProfile);
    expect(reference.delivery?.email?.urlEnv).toBe(DELIVERY_ENV.emailUrl);
    expect(reference.delivery?.sms?.tokenEnv).toBe(DELIVERY_ENV.smsToken);
    expect(reference.effects?.deliveries).toEqual([
      {
        delivery: "delivery",
        name: DELIVERY_EMAIL_EFFECT,
        channel: "email",
        template: DELIVERY_TEMPLATE_EMAIL,
      },
      {
        delivery: "delivery",
        name: DELIVERY_SMS_EFFECT,
        channel: "sms",
        template: DELIVERY_TEMPLATE_SMS,
      },
    ]);
    const toml = renderBloodHostConfig(deliveryProfile);
    expect(toml).toContain("[auth.delivery]");
    expect(toml).toContain(`url_env = ${JSON.stringify(DELIVERY_ENV.emailUrl)}`);
    expect(toml).toContain(`token_env = ${JSON.stringify(DELIVERY_ENV.smsToken)}`);
    expect(toml).toContain("[[auth.delivery.templates]]");
    expect(toml).toContain("[[auth.delivery.effects]]");
    expect(toml).not.toContain(mainEmailToken);
    expect(toml).not.toContain(mainSmsToken);
    expect(toml).not.toContain(mainSink?.url ?? "sink.invalid");

    const withDelivery = (
      delivery: unknown,
      effects?: Profile["effects"],
    ): Profile =>
      ({
        ...deliveryProfile,
        delivery,
        ...(effects !== undefined ? { effects } : {}),
      }) as unknown as Profile;

    expect(() =>
      referenceProfile(withDelivery({ ...deliveryProfile.delivery, extra: true })),
    ).toThrow(/unsupported field extra/i);
    expect(() =>
      referenceProfile(
        withDelivery({
          ...deliveryProfile.delivery,
          email: {
            ...deliveryProfile.delivery?.email,
            urlEnv: "not a name",
          },
        }),
      ),
    ).toThrow(/urlEnv/i);
    expect(() =>
      referenceProfile(
        withDelivery({
          ...deliveryProfile.delivery,
          templates: [
            {
              name: "bad.template",
              channel: "email",
              body: "Hello {{raw:name}}",
              link: "",
            },
          ],
          sms: undefined,
        }),
      ),
    ).toThrow(/placeholder/i);
    expect(() =>
      referenceProfile(
        withDelivery({
          ...deliveryProfile.delivery,
          email: undefined,
          sms: undefined,
          templates: [
            {
              name: "orphan.template",
              channel: "sms",
              body: "Hello",
              link: "",
            },
          ],
        }),
      ),
    ).toThrow(/template requires delivery\.sms/i);
    expect(() =>
      referenceProfile(
        withDelivery(deliveryProfile.delivery, {
          deliveries: [
            {
              delivery: "delivery",
              name: "missing.template.effect",
              channel: "email",
              template: "not.configured",
            },
          ],
        }),
      ),
    ).toThrow(/not configured/i);
    expect(() =>
      referenceProfile(
        withDelivery(undefined, {
          deliveries: [
            {
              delivery: "delivery",
              name: "orphan.effect",
              channel: "email",
              template: DELIVERY_TEMPLATE_EMAIL,
            },
          ],
        }),
      ),
    ).toThrow(/require a delivery configuration/i);
    expect(() =>
      referenceProfile({
        ...deliveryProfile,
        effects: {
          deliveries: [
            {
              delivery: "emailVerification",
              name: "email.verification",
              channel: "email",
            },
          ],
        },
      }),
    ).not.toThrow();
    const verificationToml = renderBloodHostConfig({
      ...deliveryProfile,
      effects: {
        deliveries: [
          {
            delivery: "emailVerification",
            name: "email.verification",
            channel: "email",
          },
        ],
      },
    });
    expect(verificationToml).toContain("email_verification = true");
    expect(verificationToml).toContain("send_verification_email = true");
    expect(verificationToml).toContain(
      'verification_effects = ["email.verification"]',
    );
    const signUpToml = renderBloodHostConfig({
      ...deliveryProfile,
      options: {
        ...deliveryProfile.options,
        emailVerification: { sendOnSignUp: true },
      },
    } as Profile);
    expect(signUpToml).toContain("send_on_sign_up = true");
    expect(signUpToml).toContain("send_verification_email = false");
    expect(() =>
      renderBloodHostConfig({
        ...deliveryProfile,
        options: {
          ...deliveryProfile.options,
          emailVerification: {
            sendVerificationEmail: { fixture: "unsupported" },
          },
        },
      } as unknown as Profile),
    ).toThrow(/emailVerification.*callback/i);
    expect(() =>
      renderBloodHostConfig({
        ...deliveryProfile,
        delivery: undefined,
        effects: {
          deliveries: [
            {
              delivery: "emailVerification",
              name: "email.verification",
              channel: "email",
            },
          ],
        },
      } as unknown as Profile),
    ).toThrow(/delivery configuration/i);
  });

  it(
    "refuses startup when configured delivery environment references are missing",
    async () => {
      const hosts = await ensureBloodHosts();
      const directory = await mkdtemp("/tmp/opencode/delivery-startup-");
      try {
        const configPath = join(directory, "config.toml");
        const toml = renderBloodHostConfig(deliveryProfile);
        await writeFile(configPath, toml, { encoding: "utf8", mode: 0o600 });
        const secret = randomBytes(24).toString("hex");
        const env: NodeJS.ProcessEnv = {
          ...process.env,
          BETTER_AUTH_URL: "http://127.0.0.1:4317",
          BETTER_AUTH_SECRET: secret,
          DATABASE_URL: "postgresql://postgres:synthetic@127.0.0.1:1/synthetic",
        };
        for (const key of Object.values(DELIVERY_ENV)) {
          delete env[key];
        }
        for (const binary of [hosts.probe, hosts.server]) {
          const result = await runProcess(binary, ["serve", configPath], env);
          expect(result.code).toBe(1);
          expect(result.stderr).toContain("missing_delivery_config");
          expect(result.stderr).not.toContain(secret);
          expect(result.stderr).not.toContain("synthetic@127.0.0.1");
          expect(result.stderr).not.toContain("http://127.0.0.1:4317");
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    },
    { timeout: 120_000 },
  );
});
