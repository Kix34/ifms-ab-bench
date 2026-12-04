// Semgrep rule test file (run: semgrep --test .semgrep/rules).
// `ruleid:` marks lines that MUST match, `ok:` marks lines that must NOT match.
type P = { v: string; set: (s: string) => void };

export function NotMasked({ v, set }: P) {
  // ruleid: ifms-react-password-field-not-masked
  return <input id="a" autoComplete="current-password" value={v} onChange={(e) => set(e.target.value)} />;
}
export function TextType({ v }: P) {
  // ruleid: ifms-react-password-field-not-masked
  return <input type="text" autoComplete="new-password" value={v} />;
}
export function Masked({ v }: P) {
  // ok: ifms-react-password-field-not-masked
  return <input id="b" type="password" autoComplete="current-password" required value={v} />;
}
export function MaskedOtherOrder({ v }: P) {
  // ok: ifms-react-password-field-not-masked
  return <input autoComplete="new-password" type="password" value={v} />;
}
export function PasteBlocked() {
  // ruleid: ifms-react-password-field-blocks-managers
  return <input type="password" autoComplete="new-password" onPaste={(e) => e.preventDefault()} />;
}
export function ManagersBlocked({ v }: P) {
  // ruleid: ifms-react-password-field-blocks-managers
  return <input type="password" autoComplete="off" value={v} />;
}
export function ManagersAllowed({ v }: P) {
  // ok: ifms-react-password-field-blocks-managers
  return <input type="password" autoComplete="current-password" value={v} />;
}
