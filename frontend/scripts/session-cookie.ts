// Shared helper for the Node e2e scripts. Login returns the access token ONLY as the HttpOnly
// session cookie (Set-Cookie "__Host-ifms_session"); Node has no cookie jar, so the scripts read
// the token from that response header and send it as "authorization: Bearer" (the backend
// accepts both). Tokens are never printed.
import type { Client } from "@connectrpc/connect";
import type { AuthService, LoginResponse } from "../src/gen/ifms/v1/auth_pb.ts";

export async function loginWithCookie(
  auth: Client<typeof AuthService>,
  email: string,
  password: string,
): Promise<{ res: LoginResponse; token: string }> {
  let setCookie = "";
  const res = await auth.login(
    { email, password },
    { onHeader: (h) => (setCookie = h.get("set-cookie") ?? "") },
  );
  // "ifms_session" (no prefix) on the lab stand with the flag "cookie".
  const m = /(?:__Host-)?ifms_session=([^;,\s]+)/.exec(setCookie);
  if (!m) throw new Error("Login response has no session cookie");
  return { res, token: m[1] };
}
