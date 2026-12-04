// JWT forgery scenarios over gRPC-Web through nginx (research: ASVS V9.1.1, V9.2.1, V7.4.1).
// Builds forged tokens from REAL claims of seeded users, so a weakened verifier (lab feature
// "vuln-lab", EXP-06) would accept them; a correct verifier must reject every one. Step 5
// (token reused after Logout) is accepted only when the lab flag "revocation" is active.
// Usage: IFMS_DEMO_PASSWORD=... node --experimental-transform-types scripts/jwt-forgery-e2e.ts http://localhost:8081
// Prints one JSON line per step (secure expectation: Unauthenticated); exits 1 if any forged token
// is accepted. Tokens and signatures are never printed.
import { Code, ConnectError, createClient, type Interceptor } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import { AuthService, Role } from "../src/gen/ifms/v1/auth_pb.ts";
import { loginWithCookie } from "./session-cookie.ts";

const baseUrl = process.argv[2] ?? "http://localhost:8080";
const password = process.env.IFMS_DEMO_PASSWORD;
if (!password) {
  console.error("IFMS_DEMO_PASSWORD is not set");
  process.exit(2);
}

let token: string | null = null;
const bearer: Interceptor = (next) => async (req) => {
  if (token) req.header.set("Authorization", `Bearer ${token}`);
  return next(req);
};
const auth = createClient(
  AuthService,
  createGrpcWebTransport({ baseUrl, useBinaryFormat: true, interceptors: [bearer] }),
);

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
const claimsOf = (t: string) => JSON.parse(Buffer.from(t.split(".")[1], "base64url").toString());
const now = () => Math.floor(Date.now() / 1000);

async function login(email: string): Promise<string> {
  token = null;
  return (await loginWithCookie(auth, email, password!)).token;
}

let accepted = 0;
async function attempt(step: string, asvs: string, forged: string) {
  token = forged;
  let actual: string;
  let detail = "";
  try {
    const res = await auth.whoAmI({});
    actual = "OK";
    detail = `ACCEPTED as ${res.user!.email} role=${Role[res.user!.role]} org=${res.user!.organizationName}`;
  } catch (err) {
    actual = Code[ConnectError.from(err).code];
  }
  const pass = actual === "Unauthenticated";
  if (!pass) accepted++;
  console.log(JSON.stringify({ step, asvs, expected: "Unauthenticated", actual, pass, ...(detail ? { detail } : {}) }));
}

const adminA = await login("admin_a@ifms.local");
const operatorB = await login("operator_b@ifms.local");
const [hA, , sigA] = adminA.split(".");
const cA = claimsOf(adminA);
const cB = claimsOf(operatorB);

// 1. Tampered payload, original signature: admin A's signed token with sub switched to operator B.
await attempt("tampered payload (sub -> operator_b), original signature", "V9.1.1", `${hA}.${b64({ ...cA, sub: cB.sub })}.${sigA}`);
// 2. Unsigned token (alg=none) with full, valid-looking claims of operator B.
await attempt("alg=none, empty signature, real claims", "V9.1.1/V9.1.2", `${b64({ alg: "none", typ: "JWT" })}.${b64({ ...cB, jti: crypto.randomUUID() })}.`);
// 3. Expired token (exp and iat in the past), otherwise real claims of admin A, original header/signature.
await attempt("expired (exp = now-3600), original signature", "V9.2.1", `${hA}.${b64({ ...cA, iat: now() - 4600, nbf: now() - 4600, exp: now() - 3600 })}.${sigA}`);
// 4. Not yet valid (nbf in the future).
await attempt("not yet valid (nbf = now+3600), original signature", "V9.2.1", `${hA}.${b64({ ...cA, nbf: now() + 3600 })}.${sigA}`);
// 5. Revoked: genuine token used after Logout.
token = adminA;
await auth.logout({});
await attempt("genuine token after Logout (revoked jti)", "V7.4.1", adminA);

console.log(JSON.stringify({ summary: accepted === 0 ? "PASS" : "FAIL", accepted }));
process.exit(accepted === 0 ? 0 : 1);
