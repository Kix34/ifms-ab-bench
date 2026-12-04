import { useCallback, useState, type FormEvent } from "react";
import type { Product } from "../gen/ifms/v1/catalog_pb";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { useCan } from "../auth/permissions";
import { useAsync } from "../lib/useAsync";
import { money, parseMoney } from "../lib/format";
import {
  Button, Card, Empty, ErrorBanner, Field, Input, Loading, PageHeader, SuccessBanner, Table, Td,
} from "../components/ui";

type Draft = { sku: string; name: string; description: string; price: string };
const emptyDraft: Draft = { sku: "", name: "", description: "", price: "" };

function toDraft(p: Product): Draft {
  return { sku: p.sku, name: p.name, description: p.description, price: money(p.unitPriceCents).replace(/,/g, "") };
}

function ProductForm({
  initial,
  submitLabel,
  onSubmit,
  onCancel,
}: {
  initial: Draft;
  submitLabel: string;
  onSubmit: (d: Draft & { cents: bigint }) => Promise<void>;
  onCancel?: () => void;
}) {
  const [d, setD] = useState(initial);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const cents = parseMoney(d.price);
    if (cents === null) {
      setError("Price must be a number with at most 2 decimals, e.g. 12.50");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onSubmit({ ...d, cents });
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <ErrorBanner message={error} />
      <div className="grid gap-3 md:grid-cols-4">
        <Field label="SKU">
          <Input required maxLength={64} value={d.sku} onChange={(e) => setD({ ...d, sku: e.target.value })} />
        </Field>
        <Field label="Name">
          <Input required maxLength={200} value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} />
        </Field>
        <Field label="Unit price">
          <Input required inputMode="decimal" value={d.price} onChange={(e) => setD({ ...d, price: e.target.value })} />
        </Field>
        <Field label="Description">
          <Input maxLength={2000} value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} />
        </Field>
      </div>
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          {submitLabel}
        </Button>
        {onCancel && (
          <Button variant="secondary" onClick={onCancel}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
}

export function ProductsPage() {
  const can = useCan();
  const canWrite = can("products:write");
  const [query, setQuery] = useState("");
  const [search, setSearch] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const load = useCallback(() => api.products.listProducts({ query: search }), [search]);
  const { data, error, loading, reload } = useAsync(load);

  async function create(d: Draft & { cents: bigint }) {
    const res = await api.products.createProduct({
      sku: d.sku, name: d.name, description: d.description, unitPriceCents: d.cents,
    });
    setCreating(false);
    setNotice(`Product ${res.product?.sku} created.`);
    reload();
  }

  async function update(id: string, d: Draft & { cents: bigint }) {
    await api.products.updateProduct({ id, sku: d.sku, name: d.name, description: d.description, unitPriceCents: d.cents });
    setEditing(null);
    setNotice("Product updated.");
    reload();
  }

  async function remove(p: Product) {
    if (!window.confirm(`Delete product ${p.sku}?`)) return;
    setActionError(null);
    try {
      await api.products.deleteProduct({ id: p.id });
      setNotice(`Product ${p.sku} deleted.`);
      reload();
    } catch (err) {
      setActionError(describeError(err));
    }
  }

  return (
    <>
      <PageHeader title="Products">
        {canWrite && !creating && <Button onClick={() => { setCreating(true); setNotice(null); }}>New product</Button>}
      </PageHeader>
      <SuccessBanner message={notice} />
      <ErrorBanner message={actionError} />
      {creating && (
        <div className="mb-4">
          <Card title="New product">
            <ProductForm initial={emptyDraft} submitLabel="Create" onSubmit={create} onCancel={() => setCreating(false)} />
          </Card>
        </div>
      )}
      <Card>
        <form
          className="mb-3 flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setSearch(query.trim());
          }}
        >
          <Input placeholder="Search by SKU or name" maxLength={100} value={query} onChange={(e) => setQuery(e.target.value)} />
          <Button type="submit" variant="secondary">
            Search
          </Button>
        </form>
        <ErrorBanner message={error} />
        {loading && <Loading />}
        {data && data.products.length === 0 && <Empty>No products found.</Empty>}
        {data && data.products.length > 0 && (
          <Table head={["SKU", "Name", "Description", "Unit price", ...(canWrite ? ["Actions"] : [])]}>
            {data.products.map((p) =>
              editing === p.id ? (
                <tr key={p.id}>
                  <td colSpan={5} className="bg-slate-50 p-3">
                    <ProductForm
                      initial={toDraft(p)}
                      submitLabel="Save"
                      onSubmit={(d) => update(p.id, d)}
                      onCancel={() => setEditing(null)}
                    />
                  </td>
                </tr>
              ) : (
                <tr key={p.id}>
                  <Td className="font-mono">{p.sku}</Td>
                  <Td>{p.name}</Td>
                  <Td className="text-slate-600">{p.description}</Td>
                  <Td>{money(p.unitPriceCents)}</Td>
                  {canWrite && (
                    <Td>
                      <div className="flex gap-2">
                        <Button variant="secondary" onClick={() => { setEditing(p.id); setNotice(null); }}>
                          Edit
                        </Button>
                        <Button variant="danger" onClick={() => void remove(p)}>
                          Delete
                        </Button>
                      </div>
                    </Td>
                  )}
                </tr>
              ),
            )}
          </Table>
        )}
      </Card>
    </>
  );
}
