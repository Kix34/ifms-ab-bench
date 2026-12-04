import { useState, type FormEvent } from "react";
import { Code, ConnectError } from "@connectrpc/connect";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { href } from "../lib/route";
import { CodeInput } from "../components/CodeInput";

// Password rules mirror the backend (which enforces them).
const MIN_LEN = 12;
const MAX_LEN = 128;

type Step = { kind: "form" } | { kind: "code"; challengeId: string; maskedEmail: string } | { kind: "done" };

const inputClass = "mt-1 w-full rounded border border-slate-300 px-3 py-2";
const buttonClass = "mt-5 w-full rounded bg-slate-800 px-3 py-2 text-white hover:bg-slate-700 disabled:opacity-60";

/** Self-registration: a new organization and its first administrator, confirmed by an e-mailed code. */
export function RegisterPage() {
  const [step, setStep] = useState<Step>({ kind: "form" });
  const [organization, setOrganization] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function register(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if ([...password].length < MIN_LEN) return setError(`The password must be at least ${MIN_LEN} characters long.`);
    if (password !== repeat) return setError("The passwords do not match.");
    setBusy(true);
    try {
      const r = await api.auth.register({ organizationName: organization, displayName: name, email, password });
      setPassword("");
      setRepeat("");
      setCode("");
      setStep({ kind: "code", challengeId: r.challengeId, maskedEmail: r.maskedEmail });
    } catch (err) {
      const c = ConnectError.from(err).code;
      setError(c === Code.AlreadyExists ? "This organization name is already taken." : describeError(err));
    } finally {
      setBusy(false);
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault();
    if (step.kind !== "code") return;
    setBusy(true);
    setError(null);
    try {
      await api.auth.confirmRegistration({ challengeId: step.challengeId, code });
      setStep({ kind: "done" });
    } catch (err) {
      const c = ConnectError.from(err).code;
      setError(
        c === Code.Unauthenticated
          ? "The code is wrong or has expired. After 5 wrong attempts start the registration again."
          : describeError(err),
      );
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  const errorBox = error && (
    <p className="mt-3 rounded bg-red-50 p-2 text-sm text-red-700" role="alert">
      {error}
    </p>
  );
  const signIn = (
    <p className="mt-4 text-center text-sm text-slate-600">
      <a href={href({ page: "dashboard" })} className="underline">
        Back to sign in
      </a>
    </p>
  );

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-xl font-semibold">Register an organization</h1>
        {step.kind === "form" && (
          <form onSubmit={register}>
            <p className="mt-2 text-sm text-slate-600">
              Creates a new organization with you as its administrator. Your e-mail is confirmed with a code before
              anything is created.
            </p>
            {errorBox}
            <label className="mt-4 block text-sm font-medium" htmlFor="org">
              Organization name
            </label>
            <input id="org" required minLength={2} maxLength={100} value={organization} onChange={(e) => setOrganization(e.target.value)} className={inputClass} />
            <label className="mt-3 block text-sm font-medium" htmlFor="name">
              Your name
            </label>
            <input id="name" required maxLength={100} autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} className={inputClass} />
            <label className="mt-3 block text-sm font-medium" htmlFor="email">
              Email
            </label>
            <input id="email" type="email" required maxLength={254} autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} className={inputClass} />
            <label className="mt-3 block text-sm font-medium" htmlFor="password">
              Password
            </label>
            <input
              id="password"
              type="password"
              required
              minLength={MIN_LEN}
              maxLength={MAX_LEN}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={inputClass}
            />
            <label className="mt-3 block text-sm font-medium" htmlFor="repeat">
              Repeat password
            </label>
            <input
              id="repeat"
              type="password"
              required
              maxLength={MAX_LEN}
              autoComplete="new-password"
              value={repeat}
              onChange={(e) => setRepeat(e.target.value)}
              className={inputClass}
            />
            <button type="submit" disabled={busy} className={buttonClass}>
              {busy ? "Sending code…" : "Continue"}
            </button>
            {signIn}
          </form>
        )}
        {step.kind === "code" && (
          <form onSubmit={confirm}>
            <p className="mt-2 text-sm text-slate-600">
              If the address can be used, a 6-digit code has been sent to{" "}
              <span className="font-medium">{step.maskedEmail}</span>. It is valid for 10 minutes.
            </p>
            {errorBox}
            <CodeInput value={code} onChange={setCode} />
            <button type="submit" disabled={busy || code.length !== 6} className={buttonClass}>
              {busy ? "Checking…" : "Create organization"}
            </button>
            {signIn}
          </form>
        )}
        {step.kind === "done" && (
          <>
            <p className="mt-3 rounded bg-green-50 p-2 text-sm text-green-800" role="status">
              Your organization has been created. Sign in with your e-mail and password.
            </p>
            {signIn}
          </>
        )}
      </div>
    </main>
  );
}
