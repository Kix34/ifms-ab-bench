import { useState, type FormEvent } from "react";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { clearSession } from "../api/session";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBanner, Field, Input, PageHeader, SuccessBanner } from "../components/ui";
import { CodeInput } from "../components/CodeInput";

// Password rules mirror the backend (which enforces them): 12..128 characters, any
// composition, not one of the 10 000 most common passwords.
const MIN_LEN = 12;
const MAX_LEN = 128;

export function AccountPage({ forced = false }: { forced?: boolean }) {
  const { session } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if ([...next].length < MIN_LEN) return setError(`The new password must be at least ${MIN_LEN} characters long.`);
    if (next !== confirm) return setError("The new passwords do not match.");
    setBusy(true);
    try {
      await api.users.changePassword({ currentPassword: current, newPassword: next });
      // The server invalidated every session of this user, including the current one.
      clearSession("password-changed");
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader title="Account" />
      <div className="max-w-md">
        <Card title="Change password">
          {forced && (
            <p className="mb-3 rounded bg-amber-50 p-2 text-sm text-amber-800" role="status">
              Your account uses an initial password issued by an administrator. Choose your own password to continue.
            </p>
          )}
          <p className="mb-3 text-sm text-slate-600">
            Signed in as <span className="font-medium">{session?.user.email}</span>. Use at least {MIN_LEN} characters;
            a long passphrase is best. After the change you will be signed out of all sessions.
          </p>
          <form onSubmit={submit} className="flex flex-col gap-3">
            <Field label="Current password">
              <Input
                type="password"
                autoComplete="current-password"
                required
                maxLength={1024}
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
              />
            </Field>
            <Field label="New password">
              <Input
                type="password"
                autoComplete="new-password"
                required
                minLength={MIN_LEN}
                maxLength={MAX_LEN}
                value={next}
                onChange={(e) => setNext(e.target.value)}
              />
            </Field>
            <Field label="Repeat new password">
              <Input
                type="password"
                autoComplete="new-password"
                required
                maxLength={MAX_LEN}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
            </Field>
            <div>
              <Button type="submit" disabled={busy}>
                Change password
              </Button>
            </div>
            <ErrorBanner message={error} />
          </form>
        </Card>
        {!forced && <TwoStepCard />}
      </div>
    </>
  );
}

/**
 * Two-step verification with an authenticator app (TOTP):
 * turn on = password -> scan the QR code -> enter a code -> save the recovery codes;
 * turn off = password + a code from the app or a recovery code.
 */
function TwoStepCard() {
  const { session, refresh } = useAuth();
  const enabled = session?.user.mfaEnabled ?? false;
  const [password, setPassword] = useState("");
  const [enrol, setEnrol] = useState<{ qr: string; secret: string } | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      await action();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  const start = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const r = await api.users.startTotpEnrollment({ currentPassword: password });
      setPassword("");
      setCode("");
      // The SVG comes from our own server; shown as an <img> (no script runs in it).
      setEnrol({ qr: `data:image/svg+xml;base64,${btoa(r.qrSvg)}`, secret: r.secretBase32 });
    });
  };

  const confirm = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      try {
        const r = await api.users.confirmTotpEnrollment({ code });
        setEnrol(null);
        setRecovery(r.recoveryCodes);
        await refresh();
      } finally {
        setCode("");
      }
    });
  };

  const disable = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      try {
        await api.users.disableTotp({ currentPassword: password, code });
      } finally {
        setPassword("");
        setCode("");
      }
      await refresh();
      setDone("Two-step verification is off.");
    });
  };

  let body;
  if (recovery) {
    body = (
      <div className="flex flex-col gap-3">
        <p className="rounded bg-amber-50 p-2 text-sm text-amber-800" role="status">
          Two-step verification is on. Save these recovery codes now (print them or store them in a password manager).
          Each code works once if you lose your phone. They will not be shown again.
        </p>
        <ul className="grid grid-cols-2 gap-1 rounded border border-slate-200 bg-slate-50 p-3 font-mono text-sm">
          {recovery.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <div>
          <Button type="button" onClick={() => setRecovery(null)}>
            I have saved the codes
          </Button>
        </div>
      </div>
    );
  } else if (enrol) {
    body = (
      <form onSubmit={confirm} className="flex flex-col gap-2">
        <ol className="list-decimal pl-5 text-sm text-slate-600">
          <li>Install an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, Aegis…).</li>
          <li>In the app tap “+” and scan this QR code.</li>
          <li>Enter the 6-digit code the app shows for IFMS.</li>
        </ol>
        <img src={enrol.qr} alt="QR code for the authenticator app" width={200} height={200} className="self-center" />
        <p className="text-xs text-slate-600">
          Cannot scan? Enter this key in the app manually (time-based):{" "}
          <span className="break-all font-mono">{enrol.secret.match(/.{1,4}/g)?.join(" ")}</span>
        </p>
        <CodeInput id="totp-code" value={code} onChange={setCode} />
        <div className="mt-3 flex gap-2">
          <Button type="submit" disabled={busy || code.length !== 6}>
            Turn on
          </Button>
          <Button type="button" onClick={() => setEnrol(null)}>
            Cancel
          </Button>
        </div>
      </form>
    );
  } else {
    body = (
      <form onSubmit={enabled ? disable : start} className="flex flex-col gap-3">
        <Field label="Current password">
          <Input
            type="password"
            autoComplete="current-password"
            required
            maxLength={1024}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
        {enabled && (
          <Field label="Code from the app or a recovery code">
            <Input autoComplete="off" required maxLength={20} value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
        )}
        <div>
          <Button type="submit" disabled={busy}>
            {enabled ? "Turn off" : "Set up"}
          </Button>
        </div>
      </form>
    );
  }

  return (
    <div className="mt-6">
      <Card title="Two-step verification">
        <p className="mb-3 text-sm text-slate-600">
          Status: <span className="font-medium">{enabled ? "on" : "off"}</span>. When it is on, signing in needs your
          password and a code from an authenticator app on your phone.
        </p>
        {body}
        <ErrorBanner message={error} />
        <SuccessBanner message={done} />
      </Card>
    </div>
  );
}
