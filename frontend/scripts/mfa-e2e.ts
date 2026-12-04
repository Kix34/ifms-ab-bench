// End-to-end check of self-registration (code e-mailed; read from the stand Mailpit SMTP
// catcher) and of two-step verification with an authenticator app (TOTP, RFC 6238: the
// script computes the codes from the enrolled secret exactly like a phone app does).
// Usage: node --experimental-transform-types --no-warnings scripts/mfa-e2e.ts https://localhost:9443
//   IFMS_MAILPIT_URL (default http://127.0.0.1:8025; the lab stand uses :8026)
// Every step states the SECURE expectation; one JSON line per step; exit 1 on failure.
// Codes, passwords and tokens are never printed.
import { createHmac } from "node:crypto";
import { Code, ConnectError, createClient, type Interceptor } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import { AuthService, type LoginResponse } from "../src/gen/ifms/v1/auth_pb.ts";
import { UserService } from "../src/gen/ifms/v1/users_pb.ts";

const baseUrl = process.argv[2] ?? "http://localhost:8080";
const mailpit = (process.env.IFMS_MAILPIT_URL ?? "http://127.0.0.1:8025").replace(/\/$/, "");

let cookie: string | null = null;
let lastSetCookie = "";
const withCookie: Interceptor = (next) => async (req) => {
  if (cookie) req.header.set("Cookie", cookie);
  const res = await next(req);
  lastSetCookie = res.header.get("set-cookie") ?? "";
  return res;
};
const transport = createGrpcWebTransport({ baseUrl, useBinaryFormat: true, interceptors: [withCookie] });
const auth = createClient(AuthService, transport);
const users = createClient(UserService, transport);

let failures = 0;
async function step(name: string, asvs: string | null, expected: Code | "OK", fn: () => Promise<string | void>) {
  let actual: string;
  let detail: string | void = undefined;
  try {
    detail = await fn();
    actual = "OK";
  } catch (err) {
    actual = Code[ConnectError.from(err).code];
  }
  const want = expected === "OK" ? "OK" : Code[expected];
  const pass = actual === want;
  if (!pass) failures++;
  console.log(JSON.stringify({ step: name, expected: want, actual, pass, ...(asvs ? { asvs } : {}), ...(detail ? { detail } : {}) }));
}
const fail = (msg: string) => new ConnectError(msg, Code.FailedPrecondition);

// ---- Mailpit ----
type MailSummary = { ID: string; To: { Address: string }[]; Subject: string; Created: string };
async function mails(to: string): Promise<MailSummary[]> {
  const res = await fetch(`${mailpit}/api/v1/messages?limit=200`);
  if (!res.ok) throw fail(`mailpit HTTP ${res.status}`);
  const body = (await res.json()) as { messages: MailSummary[] };
  return body.messages.filter((m) => m.To.some((t) => t.Address.toLowerCase() === to.toLowerCase()));
}
async function latestText(to: string, seen: number): Promise<{ text: string; count: number }> {
  for (let i = 0; i < 20; i++) {
    const list = await mails(to);
    if (list.length > seen) {
      const res = await fetch(`${mailpit}/api/v1/message/${list[0].ID}`); // newest first
      const msg = (await res.json()) as { Text: string };
      return { text: msg.Text, count: list.length };
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw fail(`no new e-mail for the test address`);
}
const codeIn = (text: string) => /code: (\d{6})/.exec(text)?.[1];

function takeCookie(): string {
  const m = /((?:__Host-)?ifms_session)=([^;,\s]+)/.exec(lastSetCookie);
  if (!m) throw fail("no session cookie");
  cookie = `${m[1]}=${m[2]}`;
  return m[1];
}

// ---- Scenario ----
const run = Date.now();
const email = `mfa-e2e-${run}@ifms.test`;
const password = `e2e owner passphrase ${run}`;
let mailCount = 0;

await step("Self-registration sends a code and creates nothing before it", null, "OK", async () => {
  const r = await auth.register({ organizationName: `E2E Org ${run}`, displayName: "E2E Owner", email, password });
  const m = await latestText(email, mailCount);
  mailCount = m.count;
  const code = codeIn(m.text);
  if (!code) throw fail("registration e-mail has no code");
  try {
    await auth.login({ email, password });
    throw fail("account exists before the code was confirmed");
  } catch (e) {
    if (ConnectError.from(e).code !== Code.Unauthenticated) throw e;
  }
  await auth.confirmRegistration({ challengeId: r.challengeId, code });
  return `masked=${r.maskedEmail}`;
});

await step("Registration with an existing e-mail looks identical and mails no code", "V6.3.8", "OK", async () => {
  const r = await auth.register({ organizationName: `E2E Dup ${run}`, displayName: "Someone", email, password: `another passphrase ${run}` });
  if (!r.challengeId || !r.maskedEmail) throw fail("response differs for an existing e-mail");
  const m = await latestText(email, mailCount);
  mailCount = m.count;
  if (codeIn(m.text)) throw fail("a code was mailed for an existing account");
  return "notice only";
});

// ---- TOTP (RFC 6238) as an authenticator app computes it ----
function base32Decode(s: string): Buffer {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let buf = 0;
  let bits = 0;
  const out: number[] = [];
  for (const ch of s) {
    buf = (buf << 5) | A.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buf >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}
function totp(secret: Buffer, offsetSteps = 0): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30) + offsetSteps));
  const h = createHmac("sha1", secret).update(counter).digest();
  const o = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
const wrong = (c: string) => String((Number(c) + 1) % 1_000_000).padStart(6, "0");

let secret = Buffer.alloc(0);
let recovery: string[] = [];
await step("Owner signs in and sets up the authenticator app", null, "OK", async () => {
  const res = await auth.login({ email, password });
  if (res.mfaRequired) throw fail("two-step verification already on");
  takeCookie();
  const start = await users.startTotpEnrollment({ currentPassword: password });
  if (!start.otpauthUri.startsWith("otpauth://totp/IFMS:") || !start.qrSvg.includes("<svg")) throw fail("bad enrolment data");
  secret = base32Decode(start.secretBase32);
  recovery = (await users.confirmTotpEnrollment({ code: totp(secret) })).recoveryCodes;
  const me = await auth.whoAmI({});
  if (!me.user?.mfaEnabled || recovery.length !== 10) throw fail("not enabled");
  await auth.logout({});
  cookie = null;
  return "10 recovery codes";
});

async function passwordStep(): Promise<string> {
  lastSetCookie = "";
  const res: LoginResponse = await auth.login({ email, password });
  if (!res.mfaRequired || res.user || /ifms_session=[^;]/.test(lastSetCookie)) throw fail("session issued without the second factor");
  return res.mfaChallengeId;
}

await step("Password alone gives no session when two-step verification is on", "V6.3.3", "OK", async () => {
  await passwordStep();
  return "mfa_required, no cookie";
});

await step("Login challenge dies after 5 wrong codes", "V6.6.3", Code.Unauthenticated, async () => {
  const c = await passwordStep();
  const valid = totp(secret, 1);
  for (let i = 0; i < 5; i++) await auth.verifyLoginCode({ challengeId: c, code: wrong(valid) }).catch(() => undefined);
  await auth.verifyLoginCode({ challengeId: c, code: valid });
});

// nginx allows 30 credential-checking calls per minute (burst 20): let the bucket refill.
await new Promise((r) => setTimeout(r, 30_000));

let used = "";
await step("Current app code starts the session", null, "OK", async () => {
  const c = await passwordStep();
  used = totp(secret, 1);
  await auth.verifyLoginCode({ challengeId: c, code: used });
  takeCookie();
  const me = await auth.whoAmI({});
  cookie = null;
  return `mfa=${me.user?.mfaEnabled}`;
});

await step("The same app code is refused on the next login (replay)", "V6.5.1", Code.Unauthenticated, async () => {
  const c = await passwordStep();
  await auth.verifyLoginCode({ challengeId: c, code: used });
});

// V6.5.5: a TOTP code lives one 30-second step (± one step of clock skew); a code five
// steps (2.5 minutes) away must not open the session.
await step("App code 2.5 minutes away is refused (code lifetime)", "V6.5.5", Code.Unauthenticated, async () => {
  const c = await passwordStep();
  await auth.verifyLoginCode({ challengeId: c, code: totp(secret, 5) });
});

await step("Recovery code signs in once", "V6.5.1", Code.Unauthenticated, async () => {
  const c1 = await passwordStep();
  await auth.verifyLoginCode({ challengeId: c1, code: recovery[0] });
  const c2 = await passwordStep();
  await auth.verifyLoginCode({ challengeId: c2, code: recovery[0] });
});

await step("Turning two-step verification off needs the second factor", "V6.3.3", Code.InvalidArgument, async () => {
  const c = await passwordStep();
  await auth.verifyLoginCode({ challengeId: c, code: recovery[1] });
  takeCookie();
  await users.disableTotp({ currentPassword: password, code: "" });
});

console.log(JSON.stringify({ summary: failures === 0 ? "PASS" : "FAIL", failures }));
process.exit(failures === 0 ? 0 : 1);
