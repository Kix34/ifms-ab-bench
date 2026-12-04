// End-to-end JWT scenario over gRPC-Web (same client stack as the browser) through nginx.
// Usage: IFMS_DEMO_PASSWORD=... node --experimental-transform-types scripts/auth-e2e.ts http://localhost:8080
// Prints one JSON line per step; exits 1 if any expectation fails. Tokens are never printed.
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

let failures = 0;
async function step(name: string, expected: Code | "OK", fn: () => Promise<string | void>) {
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
  console.log(JSON.stringify({ step: name, expected: want, actual, pass, ...(detail ? { detail } : {}) }));
}

await step("WhoAmI without token", Code.Unauthenticated, async () => {
  await auth.whoAmI({});
});
await step("Login with wrong password", Code.Unauthenticated, async () => {
  await auth.login({ email: "admin_a@ifms.local", password: "definitely-wrong" });
});
for (const email of ["admin_a@ifms.local", "operator_b@ifms.local", "viewer_a@ifms.local"]) {
  await step(`Login ${email}`, "OK", async () => {
    token = null;
    const { res, token: t } = await loginWithCookie(auth, email, password);
    token = t;
    const ttl = Number(res.expiresAt) - Math.floor(Date.now() / 1000);
    return `role=${Role[res.user!.role]} org=${res.user!.organizationName} ttl_s=${ttl}`;
  });
  await step(`WhoAmI ${email}`, "OK", async () => {
    const res = await auth.whoAmI({});
    return `role=${Role[res.user!.role]} org=${res.user!.organizationName}`;
  });
}
// Re-authentication while holding a session: the new login must terminate the presented
// token (ASVS V7.2.4). The interceptor sends the current token with the Login call.
const held = token;
let renewed: string | null = null;
await step("Re-login while holding a session", "OK", async () => {
  renewed = (await loginWithCookie(auth, "viewer_a@ifms.local", password)).token;
  return renewed !== held ? "new token issued" : "SAME token";
});
token = held;
await step("WhoAmI with the token replaced by re-login", Code.Unauthenticated, async () => {
  await auth.whoAmI({});
});
token = renewed;
await step("Logout (revoke jti)", "OK", async () => {
  await auth.logout({});
});
await step("WhoAmI with revoked token", Code.Unauthenticated, async () => {
  await auth.whoAmI({});
});
// Unsigned token built at runtime: header {"alg":"none"}, empty signature.
const b64url = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
token = `${b64url({ alg: "none", typ: "JWT" })}.${b64url({ sub: "x" })}.`;
await step("WhoAmI with alg=none token", Code.Unauthenticated, async () => {
  await auth.whoAmI({});
});

console.log(JSON.stringify({ summary: failures === 0 ? "PASS" : "FAIL", failures }));
process.exit(failures === 0 ? 0 : 1);
