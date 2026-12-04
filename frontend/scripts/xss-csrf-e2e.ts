// XSS / CSRF security regression (ASVS 5.0.0 V3.2.2, V3.4.1, V3.4.3, V3.4.5, V3.4.6, V3.5.2, V3.5.3).
// Usage: IFMS_DEMO_PASSWORD=... node --experimental-transform-types --no-warnings scripts/xss-csrf-e2e.ts https://localhost:9443
//
// XSS: the SPA renders user data only as JSX text (no raw-HTML sinks, no inline scripts) and the
//      document is served with a CSP that forbids inline/eval script, plugins, <base> and framing.
// CSRF: the session cookie is SameSite=Strict (checked in features-e2e) and the API accepts only
//      POST with the non-safelisted gRPC-Web content type: a cross-site form/simple request and a
//      GET cannot reach an RPC, and a foreign-origin preflight is refused. A state-changing RPC
//      (Logout) is used as the target, and the session must survive every forged request.
// Every step states the SECURE expectation; prints one JSON line per step; exit 1 on failure.
// Secrets and tokens are never printed.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Code, ConnectError, createClient, type Interceptor } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import { AuthService } from "../src/gen/ifms/v1/auth_pb.ts";

const baseUrl = (process.argv[2] ?? "http://localhost:8080").replace(/\/$/, "");
const password = process.env.IFMS_DEMO_PASSWORD;
if (!password) {
  console.error("IFMS_DEMO_PASSWORD is not set");
  process.exit(2);
}
const frontend = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EVIL = "https://evil.example";

let failures = 0;
async function step(name: string, asvs: string, fn: () => Promise<string> | string) {
  let pass = true;
  let detail: string;
  try {
    detail = await fn();
  } catch (e) {
    pass = false;
    detail = e instanceof ConnectError ? `${Code[e.code]}: ${e.rawMessage}` : (e as Error).message;
  }
  if (!pass) failures++;
  console.log(JSON.stringify({ step: name, expected: "OK", actual: pass ? "OK" : "FAILED", pass, asvs, detail }));
}

// ---------- 1. XSS: rendering sinks in the SPA source (static, stand-independent) ----------
function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name !== "gen") sourceFiles(p, out);
    } else if (/\.(ts|tsx)$/.test(e.name)) out.push(p);
  }
  return out;
}
const SINKS: [RegExp, string][] = [
  [/dangerouslySetInnerHTML/, "dangerouslySetInnerHTML"],
  [/\.(innerHTML|outerHTML)\s*[+]?=/, "innerHTML/outerHTML assignment"],
  [/\binsertAdjacentHTML\s*\(/, "insertAdjacentHTML"],
  [/\bdocument\.write(ln)?\s*\(/, "document.write"],
  [/\bcreateContextualFragment\s*\(/, "createContextualFragment"],
  [/\beval\s*\(/, "eval"],
  [/\bnew\s+Function\s*\(/, "new Function"],
  [/\bset(Timeout|Interval)\s*\(\s*["'`]/, "string timer"],
];
await step("SPA renders data only as text: no raw-HTML or eval sinks", "V3.2.2", () => {
  const src = path.join(frontend, "src");
  const bad: string[] = [];
  const files = sourceFiles(src);
  for (const f of files)
    fs.readFileSync(f, "utf8").split("\n").forEach((line, i) => {
      if (/^\s*(\/\/|\*)/.test(line)) return;
      for (const [re, what] of SINKS) if (re.test(line)) bad.push(`${path.relative(src, f)}:${i + 1} ${what}`);
    });
  if (bad.length) throw new Error(bad.join("; "));
  return `${files.length} files, 0 sinks`;
});
await step("index.html has no inline scripts or event handlers", "V3.4.3", () => {
  const html = fs.readFileSync(path.join(frontend, "index.html"), "utf8");
  const inline = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter((m) => !/\bsrc=/.test(m[1]) || m[2].trim());
  const handlers = html.match(/\son[a-z]+\s*=/gi) ?? [];
  if (inline.length || handlers.length) throw new Error(`inline scripts=${inline.length} handlers=${handlers.length}`);
  return "external scripts only";
});

// ---------- 2. XSS / clickjacking: response headers of the SPA document ----------
const doc = await fetch(`${baseUrl}/`);
await doc.arrayBuffer();
const csp = new Map<string, string[]>();
for (const d of (doc.headers.get("content-security-policy") ?? "").split(";")) {
  const [k, ...v] = d.trim().split(/\s+/);
  if (k) csp.set(k.toLowerCase(), v);
}
const directive = (k: string) => csp.get(k) ?? csp.get("default-src") ?? [];

await step("SPA document has a strict Content-Security-Policy", "V3.4.3", () => {
  if (csp.size === 0) throw new Error("no Content-Security-Policy header");
  const script = directive("script-src");
  const weak = script.filter((s) => ["'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:", "https:"].includes(s));
  const problems = [
    ...(script.length ? [] : ["no script-src/default-src"]),
    ...weak.map((s) => `script-src ${s}`),
    ...(csp.get("object-src")?.join(" ") === "'none'" ? [] : ["object-src is not 'none'"]),
    ...(["'none'", "'self'"].includes(csp.get("base-uri")?.join(" ") ?? "") ? [] : ["base-uri missing"]),
  ];
  if (problems.length) throw new Error(problems.join("; "));
  return `script-src ${script.join(" ")}; object-src 'none'; base-uri ${csp.get("base-uri")!.join(" ")}`;
});
await step("SPA document cannot be framed (frame-ancestors)", "V3.4.6", () => {
  const fa = csp.get("frame-ancestors")?.join(" ");
  if (fa !== "'none'" && fa !== "'self'") throw new Error(`frame-ancestors=${fa ?? "absent"}`);
  return `frame-ancestors ${fa}`;
});
await step("Referrer-Policy does not leak URLs to other sites", "V3.4.5", () => {
  const rp = (doc.headers.get("referrer-policy") ?? "").toLowerCase();
  const ok = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"];
  if (!ok.includes(rp)) throw new Error(`Referrer-Policy=${rp || "absent"}`);
  return rp;
});
if (baseUrl.startsWith("https://")) {
  await step("HTTPS response carries HSTS with max-age >= 1 year", "V3.4.1", () => {
    const hsts = doc.headers.get("strict-transport-security") ?? "";
    const age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
    if (age < 31536000) throw new Error(`Strict-Transport-Security=${hsts || "absent"}`);
    return hsts;
  });
}

// ---------- 3. CSRF: forged cross-site requests against a state-changing RPC ----------
let cookie = "";
const withCookie: Interceptor = (next) => async (req) => {
  if (cookie) req.header.set("Cookie", cookie);
  return next(req);
};
const auth = createClient(AuthService, createGrpcWebTransport({ baseUrl, useBinaryFormat: true, interceptors: [withCookie] }));
let setCookie = "";
await auth.login({ email: "viewer_a@ifms.local", password }, { onHeader: (h) => (setCookie = h.get("set-cookie") ?? "") });
const m = /((?:__Host-)?ifms_session)=([^;,\s]+)/.exec(setCookie);
if (!m) {
  console.error("login did not return a session cookie");
  process.exit(2);
}
cookie = `${m[1]}=${m[2]}`;

const LOGOUT = `${baseUrl}/ifms.v1.AuthService/Logout`;
const emptyFrame = new Uint8Array(5);
// An RPC is executed only if the response is HTTP 200 with grpc-status 0 (header or trailer frame).
async function executed(res: Response): Promise<boolean> {
  const body = new TextDecoder().decode(new Uint8Array(await res.arrayBuffer()));
  const status = res.headers.get("grpc-status") ?? /grpc-status:\s*(\d+)/.exec(body)?.[1];
  return res.status === 200 && status === "0";
}
async function sessionAlive(): Promise<void> {
  await auth.whoAmI({}); // throws Unauthenticated if a forged Logout went through
}

// Content types a cross-site <form> or fetch(mode:"no-cors") may send without a preflight.
const SIMPLE: [string, string, BodyInit][] = [
  ["text/plain", "text/plain", emptyFrame],
  ["form-urlencoded", "application/x-www-form-urlencoded", "a=1"],
  ["multipart", "multipart/form-data; boundary=x", "--x--\r\n"],
];
for (const [label, ct, body] of SIMPLE) {
  await step(`Cross-site ${label} POST to Logout is not executed`, "V3.5.2", async () => {
    const res = await fetch(LOGOUT, { method: "POST", headers: { "content-type": ct, origin: EVIL, cookie }, body });
    if (await executed(res)) throw new Error(`executed: HTTP ${res.status}`);
    await sessionAlive();
    return `HTTP ${res.status}, session intact`;
  });
}
await step("Foreign-origin CORS preflight is refused", "V3.5.2", async () => {
  const res = await fetch(LOGOUT, {
    method: "OPTIONS",
    headers: { origin: EVIL, "access-control-request-method": "POST", "access-control-request-headers": "content-type,x-grpc-web" },
  });
  await res.arrayBuffer();
  const acao = res.headers.get("access-control-allow-origin");
  if (res.ok || acao) throw new Error(`HTTP ${res.status} ACAO=${acao ?? "-"}`);
  return `HTTP ${res.status}, no ACAO`;
});
await step("State-changing RPC by GET is refused", "V3.5.3", async () => {
  const res = await fetch(LOGOUT, { headers: { origin: EVIL, cookie } });
  await res.arrayBuffer();
  if (res.status !== 403 && res.status !== 405) throw new Error(`HTTP ${res.status}`);
  await sessionAlive();
  return `HTTP ${res.status}, session intact`;
});

await auth.logout({}).catch(() => undefined); // clean-up with a legitimate same-origin call
console.log(JSON.stringify({ summary: failures === 0 ? "PASS" : "FAIL", failures }));
process.exit(failures === 0 ? 0 : 1);
