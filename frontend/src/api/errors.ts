import { Code, ConnectError } from "@connectrpc/connect";

const NETWORK_ERROR = "The server is unreachable. Check your connection and try again.";

/** Maps gRPC errors to user-facing messages without exposing internals. */
export function describeError(err: unknown): string {
  const e = ConnectError.from(err);
  switch (e.code) {
    case Code.Unauthenticated:
      return "Your session is invalid or has expired. Please sign in again.";
    case Code.PermissionDenied:
      return "You do not have permission to perform this action.";
    case Code.NotFound:
      return "The requested item was not found.";
    case Code.InvalidArgument:
    case Code.FailedPrecondition:
      return e.rawMessage || "The submitted data is invalid.";
    case Code.ResourceExhausted:
      return "Too many attempts. Please wait and try again.";
    case Code.AlreadyExists:
      return "An item with the same code already exists.";
    case Code.Unavailable:
    case Code.DeadlineExceeded:
      return NETWORK_ERROR;
    case Code.Unknown:
      // fetch() rejects with a TypeError when the network/server is unreachable.
      if (e.cause instanceof TypeError) return NETWORK_ERROR;
      return "Unexpected error. Please try again.";
    default:
      return "Unexpected error. Please try again.";
  }
}
