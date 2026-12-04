import { useCallback, useState } from "react";
import { api } from "../api/clients";
import { useAsync } from "../lib/useAsync";
import { dateTime } from "../lib/format";
import { Badge, Button, Card, Empty, ErrorBanner, Input, Loading, PageHeader, Table, Td } from "../components/ui";

export function AuditPage() {
  const [actionInput, setActionInput] = useState("");
  const [action, setAction] = useState("");
  const load = useCallback(() => api.audit.listAuditLogs({ action, limit: 200 }), [action]);
  const { data, error, loading, reload } = useAsync(load);

  return (
    <>
      <PageHeader title="Audit Log">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setAction(actionInput.trim());
          }}
        >
          <Input placeholder="Action, e.g. PRODUCT_CREATED" maxLength={64} value={actionInput} onChange={(e) => setActionInput(e.target.value)} />
          <Button type="submit" variant="secondary">
            Filter
          </Button>
          <Button variant="secondary" onClick={reload}>
            Refresh
          </Button>
        </form>
      </PageHeader>
      <Card>
        <ErrorBanner message={error} />
        {loading && <Loading />}
        {data && data.entries.length === 0 && <Empty>No audit entries.</Empty>}
        {data && data.entries.length > 0 && (
          <Table head={["Timestamp", "User", "Action", "Resource", "Details"]}>
            {data.entries.map((e) => (
              <tr key={e.id}>
                <Td className="whitespace-nowrap text-slate-600">{dateTime(e.createdAt)}</Td>
                <Td>{e.userEmail || <span className="text-slate-400">—</span>}</Td>
                <Td>
                  <Badge tone={e.action.includes("FAILED") || e.action.includes("LOCK") ? "red" : "slate"}>{e.action}</Badge>
                </Td>
                <Td>
                  <span className="font-mono text-xs">
                    {e.resourceType}
                    {e.resourceId && <span className="text-slate-500"> {e.resourceId.slice(0, 8)}…</span>}
                  </span>
                </Td>
                <Td className="font-mono text-xs text-slate-600">{e.detailsJson === "{}" ? "" : e.detailsJson}</Td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}
