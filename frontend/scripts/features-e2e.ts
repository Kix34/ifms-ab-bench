// End-to-end check of the session cookie, account management, password change and document
// upload over gRPC-Web through nginx (same client stack as the browser).
// Usage: IFMS_DEMO_PASSWORD=... node --experimental-transform-types scripts/features-e2e.ts http://localhost:8080
// Every step states the SECURE expectation: on the production stand all steps pass; on the lab
// stand the flags "upload" and "passwd" make the corresponding steps fail (defect shown).
// Prints one JSON line per step; exits 1 if any expectation fails. Secrets are never printed.
import { Code, ConnectError, createClient, type Interceptor } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import type { DescService } from "@bufbuild/protobuf";
import { AuthService, Role } from "../src/gen/ifms/v1/auth_pb.ts";
import { ProductService } from "../src/gen/ifms/v1/catalog_pb.ts";
import { FileService } from "../src/gen/ifms/v1/files_pb.ts";
import { UserService } from "../src/gen/ifms/v1/users_pb.ts";

const baseUrl = process.argv[2] ?? "http://localhost:8080";
const password = process.env.IFMS_DEMO_PASSWORD;
if (!password) {
  console.error("IFMS_DEMO_PASSWORD is not set");
  process.exit(2);
}

// Node has no cookie jar: send the session cookie explicitly, exactly as a browser would.
let cookie: string | null = null; // "name=value" exactly as received
const withCookie: Interceptor = (next) => async (req) => {
  if (cookie) req.header.set("Cookie", cookie);
  return next(req);
};
const transport = createGrpcWebTransport({ baseUrl, useBinaryFormat: true, interceptors: [withCookie] });
const c = <T extends DescService>(s: T) => createClient(s, transport);
const auth = c(AuthService);
const users = c(UserService);
const files = c(FileService);
const products = c(ProductService);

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

async function login(email: string, pw: string): Promise<string> {
  let setCookie = "";
  await auth.login({ email, password: pw }, { onHeader: (h) => (setCookie = h.get("set-cookie") ?? "") });
  // "__Host-ifms_session"; the lab flag "cookie" issues "ifms_session" instead.
  const m = /((?:__Host-)?ifms_session)=([^;,\s]+)/.exec(setCookie);
  if (!m) throw new ConnectError("no session cookie", Code.Internal);
  const attrs = ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"].filter((a) => setCookie.includes(a));
  cookie = `${m[1]}=${m[2]}`;
  return [m[1], ...attrs].join(",");
}

const pdf = new TextEncoder().encode("%PDF-1.7\n% e2e document\n");
const exe = new TextEncoder().encode("MZ\u0090 not really a pdf");
let documentId = "";
const upload = (name: string, content: Uint8Array) =>
  files.uploadFile({ name, contentType: "application/pdf", content }).then((r) => {
    documentId = r.file?.id ?? documentId;
    return `id=${r.file?.id.slice(0, 8)}`;
  });

// 1. Session cookie
await step("Login admin_a sets hardened cookie", "OK", async () => {
  const attrs = await login("admin_a@ifms.local", password!);
  if (attrs !== "__Host-ifms_session,HttpOnly,Secure,SameSite=Strict,Path=/") throw new ConnectError(attrs, Code.FailedPrecondition);
  return attrs;
});
await step("WhoAmI with cookie only (no Authorization)", "OK", async () => {
  const r = await auth.whoAmI({});
  return `role=${Role[r.user!.role]}`;
});
await step("Cross-origin request gets no Access-Control-Allow-Origin", "OK", async () => {
  const res = await fetch(`${baseUrl}/ifms.v1.AuthService/WhoAmI`, {
    method: "POST",
    headers: { "content-type": "application/grpc-web+proto", "x-grpc-web": "1", origin: "https://evil.example", cookie: cookie ?? "" },
    body: new Uint8Array(5), // empty gRPC-Web frame
  });
  const acao = res.headers.get("access-control-allow-origin");
  if (acao) throw new ConnectError(`ACAO=${acao}`, Code.FailedPrecondition);
  return "no CORS headers";
});

// 2. Documents (unique names: the lab "upload" flag stores files under the client name)
const run = Date.now();
await step("Upload valid PDF", "OK", () => upload(`e2e-${run}-invoice.pdf`, pdf));
const validDocumentId = documentId;
await step("Upload executable disguised as .pdf", Code.InvalidArgument, () => upload(`e2e-${run}-fake.pdf`, exe));
await step("Upload disallowed extension .html", Code.InvalidArgument, () => upload(`e2e-${run}-page.html`, pdf));
await step("Upload with path in name ../", Code.InvalidArgument, () => upload(`../e2e-${run}-escape.pdf`, pdf));
await step("Upload larger than 5 MiB", Code.InvalidArgument, async () => {
  const big = new Uint8Array(5 * 1024 * 1024 + 16);
  big.set(pdf);
  return upload(`e2e-${run}-big.pdf`, big);
});

// ASVS V3.2.1: API responses carry their real content type with nosniff, and documents are
// reachable only through the POST RPC (no direct GET that a browser could render).
await step("RPC response is typed gRPC-Web with nosniff", "OK", async () => {
  const res = await fetch(`${baseUrl}/ifms.v1.AuthService/WhoAmI`, {
    method: "POST",
    headers: { "content-type": "application/grpc-web+proto", "x-grpc-web": "1", cookie: cookie ?? "" },
    body: new Uint8Array(5),
  });
  const ct = res.headers.get("content-type") ?? "";
  const nosniff = res.headers.get("x-content-type-options") ?? "";
  if (!ct.startsWith("application/grpc-web") || nosniff.toLowerCase() !== "nosniff")
    throw new ConnectError(`content-type=${ct} x-content-type-options=${nosniff}`, Code.FailedPrecondition);
  return `${ct}; nosniff`;
});
await step("Document download by direct GET is refused", "OK", async () => {
  const res = await fetch(`${baseUrl}/ifms.v1.FileService/DownloadFile?id=${encodeURIComponent(validDocumentId)}`, {
    headers: { cookie: cookie ?? "" },
  });
  await res.arrayBuffer();
  if (res.status !== 403 && res.status !== 405) throw new ConnectError(`HTTP ${res.status}`, Code.FailedPrecondition);
  return `HTTP ${res.status}`;
});

// 3. Accounts and password change
const email = `e2e-${Date.now()}@ifms.local`;
let initial = "";
await step("Admin creates a VIEWER with an initial password", "OK", async () => {
  const r = await users.createUser({ email, displayName: "E2E user", role: Role.VIEWER });
  initial = r.initialPassword;
  return `initial_len=${initial.length}`;
});
await step("Login with the initial password", "OK", async () => {
  await login(email, initial);
  const me = await auth.whoAmI({});
  if (!me.user?.mustChangePassword) throw new ConnectError("must_change_password not set", Code.FailedPrecondition);
  return "must_change_password=true";
});
await step("Business RPC before changing the initial password", Code.PermissionDenied, async () => {
  await products.listProducts({});
});
// A change that should be rejected but succeeds (lab flags "passwd", "pwreuse") invalidates
// the session; log in again with the new password so the next steps test their own rule.
let currentPw = initial;
async function changeExpectingRejection(currentPassword: string, newPassword: string) {
  await users.changePassword({ currentPassword, newPassword });
  currentPw = newPassword;
  await login(email, currentPw);
}
await step("Change password with a WRONG current password", Code.InvalidArgument, () =>
  changeExpectingRejection("definitely-not-the-current-one", "e2e brand new passphrase"),
);
await step("Change password with a common password", Code.InvalidArgument, () =>
  changeExpectingRejection(currentPw, "q1w2e3r4t5y6"),
);
await step("Change password to the current password itself", Code.InvalidArgument, () =>
  changeExpectingRejection(currentPw, currentPw),
);
await step("Change password correctly", "OK", async () => {
  await users.changePassword({ currentPassword: currentPw, newPassword: "e2e another fresh passphrase" });
});
await step("Old session after password change", Code.Unauthenticated, async () => {
  await auth.whoAmI({});
});

await step("VIEWER deletes a document", Code.PermissionDenied, async () => {
  await login(email, "e2e another fresh passphrase");
  await files.deleteFile({ id: validDocumentId });
});

// 4. Clean-up: disable the e2e account
await step("Admin disables the e2e account", "OK", async () => {
  await login("admin_a@ifms.local", password!);
  const list = await users.listUsers({});
  const u = list.users.find((x) => x.email === email);
  if (!u) throw new ConnectError("created user not listed", Code.NotFound);
  await users.setUserActive({ userId: u.id, active: false });
});

console.log(JSON.stringify({ summary: failures === 0 ? "PASS" : "FAIL", failures }));
process.exit(failures === 0 ? 0 : 1);
