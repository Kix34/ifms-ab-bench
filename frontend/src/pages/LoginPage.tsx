import { useState, type FormEvent } from "react";
import { Code, ConnectError } from "@connectrpc/connect";
import { useAuth, type MfaChallenge } from "../auth/AuthContext";
import { describeError } from "../api/errors";
import { href } from "../lib/route";
import { CodeInput } from "../components/CodeInput";

const END_MESSAGES = {
  expired: "Your session has expired. Please sign in again.",
  rejected: "Your session is no longer valid. Please sign in again.",
  logout: "You have been signed out.",
  "password-changed": "Your password has been changed. Please sign in with the new password.",
} as const;

export function LoginPage() {
  const { login, verifyLoginCode, endReason } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [challenge, setChallenge] = useState<MfaChallenge | null>(null);
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const next = await login(email, password);
      if (next) {
        setChallenge(next);
        setCode("");
        setUseRecovery(false);
      }
    } catch (err) {
      const code = ConnectError.from(err).code;
      setError(
        code === Code.Unauthenticated
          ? "Invalid email or password."
          : code === Code.ResourceExhausted
            ? "Too many attempts. Please wait a few minutes and try again."
            : describeError(err),
      );
    } finally {
      setPassword("");
      setBusy(false);
    }
  }

  async function onVerify(e: FormEvent) {
    e.preventDefault();
    if (!challenge) return;
    setBusy(true);
    setError(null);
    try {
      await verifyLoginCode(challenge.challengeId, code);
    } catch (err) {
      setError(
        ConnectError.from(err).code === Code.Unauthenticated
          ? "The code is not valid. After 5 wrong attempts sign in again with your password."
          : describeError(err),
      );
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  const banner = (
    <>
      {endReason && !error && !challenge && (
        <p className="mt-3 rounded bg-amber-50 p-2 text-sm text-amber-800" role="status">
          {END_MESSAGES[endReason]}
        </p>
      )}
      {error && (
        <p className="mt-3 rounded bg-red-50 p-2 text-sm text-red-700" role="alert">
          {error}
        </p>
      )}
    </>
  );

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      {challenge ? (
        <form onSubmit={onVerify} className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
          <h1 className="text-xl font-semibold">Two-step verification</h1>
          <p className="mt-3 text-sm text-slate-600">
            {useRecovery
              ? "Enter one of your recovery codes. Each code works only once."
              : "Open your authenticator app (Google Authenticator, Microsoft Authenticator, Aegis…) and enter the 6-digit code for IFMS."}
          </p>
          {banner}
          {useRecovery ? (
            <>
              <label className="mt-4 block text-sm font-medium" htmlFor="recovery">
                Recovery code
              </label>
              <input
                id="recovery"
                autoComplete="off"
                required
                maxLength={20}
                placeholder="xxxx-xxxx"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-center font-mono text-lg"
              />
            </>
          ) : (
            <CodeInput value={code} onChange={setCode} />
          )}
          <button
            type="submit"
            disabled={busy || (useRecovery ? code.trim().length < 8 : code.length !== 6)}
            className="mt-5 w-full rounded bg-slate-800 px-3 py-2 text-white hover:bg-slate-700 disabled:opacity-60"
          >
            {busy ? "Checking…" : "Verify"}
          </button>
          <button
            type="button"
            onClick={() => {
              setUseRecovery(!useRecovery);
              setCode("");
              setError(null);
            }}
            className="mt-3 w-full text-sm text-slate-600 underline"
          >
            {useRecovery ? "Use the code from the app" : "Lost your phone? Use a recovery code"}
          </button>
          <button
            type="button"
            onClick={() => {
              setChallenge(null);
              setError(null);
            }}
            className="mt-3 w-full text-sm text-slate-600 underline"
          >
            Back to sign in
          </button>
        </form>
      ) : (
        <form onSubmit={onSubmit} className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
          <h1 className="text-xl font-semibold">IFMS sign in</h1>
          {banner}
          <label className="mt-4 block text-sm font-medium" htmlFor="email">
            Email
          </label>
          <input
            id="email"
            type="email"
            autoComplete="username"
            required
            maxLength={254}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
          />
          <label className="mt-3 block text-sm font-medium" htmlFor="password">
            Password
          </label>
          <input
            id="password"
            type="password"
            autoComplete="current-password"
            required
            maxLength={1024}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 px-3 py-2"
          />
          <button
            type="submit"
            disabled={busy}
            className="mt-5 w-full rounded bg-slate-800 px-3 py-2 text-white hover:bg-slate-700 disabled:opacity-60"
          >
            {busy ? "Signing in…" : "Sign in"}
          </button>
          <p className="mt-4 text-center text-sm text-slate-600">
            New company?{" "}
            <a href={href({ page: "register" })} className="underline">
              Register an organization
            </a>
          </p>
        </form>
      )}
    </main>
  );
}
