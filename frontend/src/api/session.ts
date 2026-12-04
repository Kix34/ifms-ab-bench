import type { CurrentUser } from "../gen/ifms/v1/auth_pb";

// The access token is NEVER visible to JavaScript: the server sets it as an HttpOnly,
// Secure, SameSite=Strict cookie (__Host-ifms_session) and the browser attaches it to every
// same-origin call. This module only keeps WHO is signed in and WHEN the session expires
// (from LoginResponse / WhoAmIResponse) — no token, no localStorage/sessionStorage.
export type Session = {
  /** Expiration time, epoch milliseconds. */
  expiresAt: number;
  user: CurrentUser;
};

export type SessionEndReason = "logout" | "expired" | "rejected" | "password-changed";

let current: Session | null = null;
let lastEndReason: SessionEndReason | null = null;
const listeners = new Set<() => void>();

function emit() {
  listeners.forEach((l) => l());
}

export function getSession(): Session | null {
  return current;
}

export function getLastEndReason(): SessionEndReason | null {
  return lastEndReason;
}

export function setSession(session: Session) {
  current = session;
  lastEndReason = null;
  emit();
}

export function clearSession(reason: SessionEndReason) {
  if (current === null) return;
  current = null;
  lastEndReason = reason;
  emit();
}

export function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
