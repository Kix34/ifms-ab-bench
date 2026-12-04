/** Input for a 6-digit e-mailed one-time code (digits only; browsers may autofill it). */
export function CodeInput({ value, onChange, id = "code" }: { value: string; onChange: (v: string) => void; id?: string }) {
  return (
    <>
      <label className="mt-4 block text-sm font-medium" htmlFor={id}>
        Verification code
      </label>
      <input
        id={id}
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9]{6}"
        maxLength={6}
        required
        value={value}
        onChange={(e) => onChange(e.target.value.replace(/\D/g, "").slice(0, 6))}
        className="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-center font-mono text-lg tracking-[0.5em]"
      />
    </>
  );
}
