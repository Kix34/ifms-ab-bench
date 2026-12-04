import { Code, ConnectError, createClient, type Client, type Interceptor } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import type { DescService } from "@bufbuild/protobuf";
import { clearSession, getSession } from "./session";

// Authentication travels in the HttpOnly session cookie, attached by the browser to
// same-origin requests; JavaScript never handles the token. This interceptor only ends the
// local session when it has expired or the server rejects the call (UNAUTHENTICATED).
const sessionInterceptor: Interceptor = (next) => async (req) => {
  const session = getSession();
  if (session && Date.now() >= session.expiresAt) {
    clearSession("expired");
    throw new ConnectError("session expired", Code.Unauthenticated);
  }
  try {
    return await next(req);
  } catch (err) {
    if (session && ConnectError.from(err).code === Code.Unauthenticated) {
      clearSession("rejected");
    }
    throw err;
  }
};

// gRPC-Web (binary protobuf) over HTTP/1.1 to the same origin (nginx / Vite proxy).
// credentials "same-origin": cookies are sent only to this origin.
export const transport = createGrpcWebTransport({
  baseUrl: window.location.origin,
  useBinaryFormat: true,
  interceptors: [sessionInterceptor],
  fetch: (input, init) => globalThis.fetch(input, { ...init, credentials: "same-origin" }),
});

export function client<T extends DescService>(service: T): Client<T> {
  return createClient(service, transport);
}
