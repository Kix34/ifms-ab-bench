import { useCallback, useState, type FormEvent } from "react";
import { OrderStatus } from "../gen/ifms/v1/orders_pb";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { useCan } from "../auth/permissions";
import { useAsync } from "../lib/useAsync";
import { dateTime, money } from "../lib/format";
import { href } from "../lib/route";
import {
  Badge, Button, Card, Empty, ErrorBanner, Field, Input, Loading, PageHeader, Select, SuccessBanner, Table, Td,
} from "../components/ui";

export function StatusBadge({ status }: { status: OrderStatus }) {
  const tone = ({
    [OrderStatus.NEW]: "blue",
    [OrderStatus.CONFIRMED]: "amber",
    [OrderStatus.COMPLETED]: "green",
    [OrderStatus.CANCELLED]: "red",
    [OrderStatus.UNSPECIFIED]: "slate",
  } as const)[status];
  return <Badge tone={tone}>{OrderStatus[status]}</Badge>;
}

type Line = { productId: string; quantity: string };

function CreateOrderForm({ onCreated }: { onCreated: (id: string, number: string) => void }) {
  const loadRefs = useCallback(
    () => Promise.all([api.warehouses.listWarehouses({}), api.products.listProducts({ limit: 500 })]),
    [],
  );
  const refs = useAsync(loadRefs);
  const [warehouseId, setWarehouseId] = useState("");
  const [lines, setLines] = useState<Line[]>([{ productId: "", quantity: "1" }]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [warehouses, products] = refs.data ?? [undefined, undefined];

  const setLine = (i: number, patch: Partial<Line>) =>
    setLines((ls) => ls.map((l, j) => (j === i ? { ...l, ...patch } : l)));

  async function submit(e: FormEvent) {
    e.preventDefault();
    const items = lines.map((l) => ({ productId: l.productId, quantity: Number(l.quantity) }));
    if (!warehouseId || items.some((i) => !i.productId)) {
      setError("Select a warehouse and a product for every line.");
      return;
    }
    if (items.some((i) => !Number.isInteger(i.quantity) || i.quantity < 1)) {
      setError("Quantities must be whole numbers greater than 0.");
      return;
    }
    if (new Set(items.map((i) => i.productId)).size !== items.length) {
      setError("Each product may appear only once.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api.orders.createOrder({ warehouseId, items });
      onCreated(res.order!.id, res.order!.orderNumber);
      setLines([{ productId: "", quantity: "1" }]);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="New order">
      <ErrorBanner message={refs.error ?? error} />
      <form onSubmit={submit} className="space-y-3">
        <Field label="Warehouse">
          <Select value={warehouseId} onChange={(e) => setWarehouseId(e.target.value)} required className="max-w-sm">
            <option value="">Select…</option>
            {warehouses?.warehouses.map((w) => (
              <option key={w.id} value={w.id}>
                {w.code} — {w.name}
              </option>
            ))}
          </Select>
        </Field>
        {lines.map((l, i) => (
          <div key={i} className="flex flex-wrap items-end gap-3">
            <Field label={`Product ${i + 1}`}>
              <Select value={l.productId} onChange={(e) => setLine(i, { productId: e.target.value })}>
                <option value="">Select…</option>
                {products?.products.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.sku} — {p.name} ({money(p.unitPriceCents)})
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Quantity">
              <Input type="number" min={1} step={1} value={l.quantity} onChange={(e) => setLine(i, { quantity: e.target.value })} className="w-28" />
            </Field>
            {lines.length > 1 && (
              <Button variant="secondary" onClick={() => setLines((ls) => ls.filter((_, j) => j !== i))}>
                Remove
              </Button>
            )}
          </div>
        ))}
        <div className="flex gap-2">
          {lines.length < 50 && (
            <Button variant="secondary" onClick={() => setLines((ls) => [...ls, { productId: "", quantity: "1" }])}>
              Add line
            </Button>
          )}
          <Button type="submit" disabled={busy}>
            Create order
          </Button>
        </div>
      </form>
    </Card>
  );
}

export function OrdersPage() {
  const can = useCan();
  const [status, setStatus] = useState<OrderStatus>(OrderStatus.UNSPECIFIED);
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const load = useCallback(() => api.orders.listOrders({ status }), [status]);
  const { data, error, loading, reload } = useAsync(load);

  return (
    <>
      <PageHeader title="Orders">
        <Select value={status} onChange={(e) => setStatus(Number(e.target.value) as OrderStatus)} aria-label="Status filter">
          <option value={OrderStatus.UNSPECIFIED}>All statuses</option>
          {[OrderStatus.NEW, OrderStatus.CONFIRMED, OrderStatus.COMPLETED, OrderStatus.CANCELLED].map((s) => (
            <option key={s} value={s}>
              {OrderStatus[s]}
            </option>
          ))}
        </Select>
        {can("orders:create") && !creating && <Button onClick={() => { setCreating(true); setNotice(null); }}>New order</Button>}
      </PageHeader>
      <SuccessBanner message={notice} />
      {creating && (
        <div className="mb-4">
          <CreateOrderForm
            onCreated={(_, number) => {
              setCreating(false);
              setNotice(`Order ${number} created.`);
              reload();
            }}
          />
          <Button variant="secondary" className="mt-2" onClick={() => setCreating(false)}>
            Close
          </Button>
        </div>
      )}
      <Card>
        <ErrorBanner message={error} />
        {loading && <Loading />}
        {data && data.orders.length === 0 && <Empty>No orders.</Empty>}
        {data && data.orders.length > 0 && (
          <Table head={["Number", "Status", "Warehouse", "Items", "Total", "Created by", "Created"]}>
            {data.orders.map((o) => (
              <tr key={o.id}>
                <Td>
                  <a className="font-mono text-blue-700 hover:underline" href={href({ page: "order", id: o.id })}>
                    {o.orderNumber}
                  </a>
                </Td>
                <Td>
                  <StatusBadge status={o.status} />
                </Td>
                <Td className="font-mono">{o.warehouseCode}</Td>
                <Td>{o.itemCount}</Td>
                <Td>{money(o.totalCents)}</Td>
                <Td className="text-slate-600">{o.createdByEmail}</Td>
                <Td className="whitespace-nowrap text-slate-600">{dateTime(o.createdAt)}</Td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}
