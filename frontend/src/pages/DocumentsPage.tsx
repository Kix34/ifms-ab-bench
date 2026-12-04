import { useCallback, useRef, useState, type FormEvent } from "react";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { useCan } from "../auth/permissions";
import { useAsync } from "../lib/useAsync";
import { dateTime } from "../lib/format";
import { Button, Card, Empty, ErrorBanner, Loading, PageHeader, SuccessBanner, Table, Td } from "../components/ui";

// Mirrors the backend rules (which enforce them): extension AND content are checked there.
const ACCEPT = ".pdf,.png,.jpg,.jpeg,.txt,.csv";
const MAX_BYTES = 5 * 1024 * 1024;

function size(bytes: bigint): string {
  const n = Number(bytes);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

export function DocumentsPage() {
  const can = useCan();
  const load = useCallback(() => api.files.listFiles({}), []);
  const { data, error, loading, reload } = useAsync(load);
  const input = useRef<HTMLInputElement>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function upload(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    setNotice(null);
    const file = input.current?.files?.[0];
    if (!file) return setFormError("Choose a file first.");
    if (file.size > MAX_BYTES) return setFormError("The file is larger than 5 MiB.");
    setBusy(true);
    try {
      const content = new Uint8Array(await file.arrayBuffer());
      const res = await api.files.uploadFile({ name: file.name, contentType: file.type, content });
      setNotice(`Uploaded ${res.file?.name}.`);
      if (input.current) input.current.value = "";
      reload();
    } catch (err) {
      setFormError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  async function download(id: string) {
    setFormError(null);
    try {
      const res = await api.files.downloadFile({ id });
      // Always saved as a download (never rendered inline in the application origin).
      const blob = new Blob([new Uint8Array(res.content)], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = res.file?.name ?? "download";
      a.rel = "noopener";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setFormError(describeError(err));
    }
  }

  async function remove(id: string, name: string) {
    if (!window.confirm(`Delete ${name}?`)) return;
    setFormError(null);
    try {
      await api.files.deleteFile({ id });
      reload();
    } catch (err) {
      setFormError(describeError(err));
    }
  }

  return (
    <>
      <PageHeader title="Documents" />
      <SuccessBanner message={notice} />
      {can("files:write") && (
        <div className="mb-4">
          <Card title="Upload document">
            <form onSubmit={upload} className="flex flex-wrap items-end gap-3">
              <input ref={input} type="file" accept={ACCEPT} className="text-sm" />
              <Button type="submit" disabled={busy}>
                Upload
              </Button>
            </form>
            <p className="mt-2 text-xs text-slate-500">PDF, PNG, JPG, TXT or CSV, up to 5 MiB.</p>
          </Card>
        </div>
      )}
      <ErrorBanner message={formError} />
      <Card>
        <ErrorBanner message={error} />
        {loading && <Loading />}
        {data && data.files.length === 0 && <Empty>No documents.</Empty>}
        {data && data.files.length > 0 && (
          <Table head={["Name", "Type", "Size", "Uploaded by", "Uploaded", ""]}>
            {data.files.map((f) => (
              <tr key={f.id}>
                <Td>{f.name}</Td>
                <Td className="font-mono text-xs">{f.contentType}</Td>
                <Td>{size(f.sizeBytes)}</Td>
                <Td className="text-slate-600">{f.uploadedByEmail}</Td>
                <Td className="text-slate-600">{dateTime(f.createdAt)}</Td>
                <Td>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => void download(f.id)}
                      className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-50"
                    >
                      Download
                    </button>
                    {can("files:delete") && (
                      <button
                        type="button"
                        onClick={() => void remove(f.id, f.name)}
                        className="rounded border border-red-300 px-2 py-0.5 text-xs text-red-700 hover:bg-red-50"
                      >
                        Delete
                      </button>
                    )}
                  </div>
                </Td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}
