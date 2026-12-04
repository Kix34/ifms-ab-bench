// Semgrep rule test file (run: semgrep --test .semgrep/rules).

export function bad(token: string) {
  // ruleid: ifms-ts-web-storage-write
  localStorage.setItem("access_token", token);
  // ruleid: ifms-ts-web-storage-write
  window.sessionStorage.setItem("jwt", token);
}

export function good(token: string) {
  const memory = { token };
  // ok: ifms-ts-web-storage-write
  return memory.token;
}

export function Html({ html }: { html: string }) {
  // ruleid: ifms-react-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function Text({ text }: { text: string }) {
  // ok: ifms-react-dangerously-set-inner-html
  return <div>{text}</div>;
}
