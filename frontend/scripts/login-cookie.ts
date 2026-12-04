// Prints the session cookie ("name=value") of a demo user for tools that need an authenticated
// session (research: ASVS v2 level 2, Nuclei with a Cookie header). Used only by
// research/asvs-coverage/v2/scripts/run-level2b.sh; the caller never writes it to evidence.
// Usage: IFMS_DEMO_PASSWORD=... node --experimental-transform-types --import ./scripts/ts-resolve.mjs \
//          scripts/login-cookie.ts https://127.0.0.1:8443 [email]
import { createClient } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import { AuthService } from "../src/gen/ifms/v1/auth_pb.ts";

const baseUrl = process.argv[2] ?? "https://127.0.0.1:8443";
const email = process.argv[3] ?? "admin_a@ifms.local";
const password = process.env.IFMS_DEMO_PASSWORD;
if (!password) {
  console.error("IFMS_DEMO_PASSWORD is not set");
  process.exit(2);
}
const auth = createClient(AuthService, createGrpcWebTransport({ baseUrl }));
let setCookie = "";
await auth.login({ email, password }, { onHeader: (h) => (setCookie = h.get("set-cookie") ?? "") });
const m = /((?:__Host-)?ifms_session)=([^;,\s]+)/.exec(setCookie);
if (!m) {
  console.error("Login response has no session cookie");
  process.exit(1);
}
process.stdout.write(`${m[1]}=${m[2]}`);
