import { useCallback, useState, type FormEvent } from "react";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { useCan } from "../auth/permissions";
import { useAsync } from "../lib/useAsync";
import { dateTime } from "../lib/format";
import { Button, Card, Empty, ErrorBanner, Field, Input, Loading, PageHeader, SuccessBanner, Table, Td } from "../components/ui";

export function WarehousesPage() {
  const can = useCan();
  const load = useCallback(() => api.warehouses.listWarehouses({}), []);
  const { data, error, loading, reload } = useAsync(load);
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      const res = await api.warehouses.createWarehouse({ code, name });
      setNotice(`Warehouse ${res.warehouse?.code} created.`);
      setCode("");
      setName("");
      reload();
    } catch (err) {
      setFormError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader title="Warehouses" />
      <SuccessBanner message={notice} />
      {can("warehouses:write") && (
        <div className="mb-4">
          <Card title="New warehouse">
            <form onSubmit={create} className="flex flex-wrap items-end gap-3">
              <Field label="Code">
                <Input required maxLength={32} value={code} onChange={(e) => setCode(e.target.value)} />
              </Field>
              <Field label="Name">
                <Input required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
              </Field>
              <Button type="submit" disabled={busy}>
                Create
              </Button>
            </form>
            <div className="mt-3">
              <ErrorBanner message={formError} />
            </div>
          </Card>
        </div>
      )}
      <Card>
        <ErrorBanner message={error} />
        {loading && <Loading />}
        {data && data.warehouses.length === 0 && <Empty>No warehouses.</Empty>}
        {data && data.warehouses.length > 0 && (
          <Table head={["Code", "Name", "Created"]}>
            {data.warehouses.map((w) => (
              <tr key={w.id}>
                <Td className="font-mono">{w.code}</Td>
                <Td>{w.name}</Td>
                <Td className="text-slate-600">{dateTime(w.createdAt)}</Td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}
