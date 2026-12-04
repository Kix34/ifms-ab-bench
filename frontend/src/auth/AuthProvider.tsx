import { useCallback, useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";
import { AuthService } from "../gen/ifms/v1/auth_pb";
import { client } from "../api/transport";
import { clearSession, getLastEndReason, getSession, setSession, subscribe } from "../api/session";
import { AuthContext, type AuthContextValue, type MfaChallenge } from "./AuthContext";
import type { LoginResponse } from "../gen/ifms/v1/auth_pb";

const auth = client(AuthService);

// The session cookie was set by the server; keep only the expiry and the user in memory.
function startSession(res: LoginResponse) {
  if (!res.user) throw new Error("malformed login response");
  setSession({ expiresAt: Number(res.expiresAt) * 1000, user: res.user });
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const session = useSyncExternalStore(subscribe, getSession);
  const endReason = useSyncExternalStore(subscribe, getLastEndReason);
  const [ready, setReady] = useState(false);

  // After a page reload the HttpOnly cookie may still hold a valid session: ask the server
  // who we are (the token itself is never readable here).
  useEffect(() => {
    let cancelled = false;
    auth
      .whoAmI({})
      .then((res) => {
        if (!cancelled && res.user) {
          setSession({ expiresAt: Number(res.expiresAt) * 1000, user: res.user });
        }
      })
      .catch(() => {
        /* no valid session cookie: show the login page */
      })
      .finally(() => {
        if (!cancelled) setReady(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // No refresh tokens: when the access token expires the user must sign in again.
  useEffect(() => {
    if (!session) return;
    const ms = Math.max(0, session.expiresAt - Date.now());
    const timer = window.setTimeout(() => clearSession("expired"), ms);
    return () => window.clearTimeout(timer);
  }, [session]);

  const login = useCallback(async (email: string, password: string): Promise<MfaChallenge | null> => {
    const res = await auth.login({ email, password });
    // Two-step verification: no session yet, the second step is still required.
    if (res.mfaRequired) return { challengeId: res.mfaChallengeId };
    startSession(res); // the server set the session cookie
    return null;
  }, []);

  const verifyLoginCode = useCallback(async (challengeId: string, code: string) => {
    startSession(await auth.verifyLoginCode({ challengeId, code }));
  }, []);

  const refresh = useCallback(async () => {
    const res = await auth.whoAmI({});
    if (res.user) setSession({ expiresAt: Number(res.expiresAt) * 1000, user: res.user });
  }, []);

  const logout = useCallback(async () => {
    try {
      await auth.logout({}); // the server revokes the token's jti and expires the cookie
    } finally {
      clearSession("logout");
    }
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ session, endReason, ready, login, verifyLoginCode, refresh, logout }),
    [session, endReason, ready, login, verifyLoginCode, refresh, logout],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
