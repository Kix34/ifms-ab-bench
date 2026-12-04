import { createContext, useContext } from "react";
import type { Session, SessionEndReason } from "../api/session";

/** Password accepted; the code of the authenticator app (or a recovery code) is still required. */
export type MfaChallenge = { challengeId: string };

export type AuthContextValue = {
  session: Session | null;
  endReason: SessionEndReason | null;
  /** False until the initial WhoAmI (session restore after reload) has finished. */
  ready: boolean;
  /** Returns a challenge when the account has two-step verification enabled. */
  login: (email: string, password: string) => Promise<MfaChallenge | null>;
  verifyLoginCode: (challengeId: string, code: string) => Promise<void>;
  /** Reloads the current user (e.g. after switching two-step verification). */
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
};

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
