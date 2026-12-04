import { useCallback, useState, type FormEvent } from "react";
import { MovementType } from "../gen/ifms/v1/inventory_pb";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { useCan } from "../auth/permissions";
import { useAsync } from "../lib/useAsync";
import { dateTime } from "../lib/format";
import {
  Badge, Button, Card, Empty, ErrorBanner, Field, Input, Loading, PageHeader, Select, SuccessBanner, Table, Td,
} from "../components/ui";

function StockForm({ onDone }: { onDone: (msg: string) => void }) {
  const loadRefs = useCallback(
    () => Promise.all([api.warehouses.listWarehouses({}), api.products.listProducts({ limit: 500 })]),
    [],
  );
  const refs = useAsync(loadRefs);
  const [warehouseId, setWarehouseId] = useState("");
  const [productId, setProductId] = useState("");
  const [quantity, setQuantity] = useState("1");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(kind: "receive" | "issue", e?: FormEvent) {
    e?.preventDefault();
    const qty = Number(quantity);
    if (!warehouseId || !productId) {
      setError("Select a warehouse and a product.");
      return;
    }
    if (!Number.isInteger(qty) || qty < 1 || qty > 1_000_000) {
      setError("Quantity must be a whole number between 1 and 1000000.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const req = { warehouseId, productId, quantity: qty, note };
      const res = kind === "receive" ? await api.inventory.receiveStock(req) : await api.inventory.issueStock(req);
      const b = res.balance!;
      onDone(`${kind === "receive" ? "Received" : "Issued"} ${qty} × ${b.productSku} at ${b.warehouseCode}. New balance: ${b.quantity}.`);
      setNote("");
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  const [warehouses, products] = refs.data ?? [undefined, undefined];
  return (
    <Card title="Receive / issue stock">
      <ErrorBanner message={refs.error ?? error} />
      <form onSubmit={(e) => void submit("receive", e)} className="flex flex-wrap items-end gap-3">
        <Field label="Warehouse">
          <Select value={warehouseId} onChange={(e) => setWarehouseId(e.target.value)} required>
            <option value="">Select…</option>
            {warehouses?.warehouses.map((w) => (
              <option key={w.id} value={w.id}>
                {w.code} — {w.name}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Product">
          <Select value={productId} onChange={(e) => setProductId(e.target.value)} required>
            <option value="">Select…</option>
            {products?.products.map((p) => (
              <option key={p.id} value={p.id}>
                {p.sku} — {p.name}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Quantity">
          <Input type="number" min={1} max={1000000} step={1} value={quantity} onChange={(e) => setQuantity(e.target.value)} className="w-28" />
        </Field>
        <Field label="Note">
          <Input maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <Button type="submit" disabled={busy}>
          Receive
        </Button>
        <Button variant="secondary" disabled={busy} onClick={() => void submit("issue")}>
          Issue
        </Button>
      </form>
    </Card>
  );
}

export function InventoryPage() {
  const can = useCan();
  const [warehouseFilter, setWarehouseFilter] = useState("");
  const [notice, setNotice] = useState<string | null>(null);

  const loadWarehouses = useCallback(() => api.warehouses.listWarehouses({}), []);
  const warehouses = useAsync(loadWarehouses);
  const loadBalances = useCallback(
    () => api.inventory.listBalances({ warehouseId: warehouseFilter }),
    [warehouseFilter],
  );
  const balances = useAsync(loadBalances);
  const loadMovements = useCallback(
    () => api.inventory.listMovements({ warehouseId: warehouseFilter, limit: 50 }),
    [warehouseFilter],
  );
  const movements = useAsync(loadMovements);

  return (
    <>
      <PageHeader title="Inventory">
        <Select value={warehouseFilter} onChange={(e) => setWarehouseFilter(e.target.value)} aria-label="Warehouse filter">
          <option value="">All warehouses</option>
          {warehouses.data?.warehouses.map((w) => (
            <option key={w.id} value={w.id}>
              {w.code}
            </option>
          ))}
        </Select>
      </PageHeader>
      <SuccessBanner message={notice} />
      {can("inventory:write") && (
        <div className="mb-4">
          <StockForm
            onDone={(msg) => {
              setNotice(msg);
              balances.reload();
              movements.reload();
            }}
          />
        </div>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Stock balances">
          <ErrorBanner message={balances.error} />
          {balances.loading && <Loading />}
          {balances.data && balances.data.balances.length === 0 && <Empty>No stock records.</Empty>}
          {balances.data && balances.data.balances.length > 0 && (
            <Table head={["Warehouse", "SKU", "Product", "Quantity"]}>
              {balances.data.balances.map((b) => (
                <tr key={b.id}>
                  <Td className="font-mono">{b.warehouseCode}</Td>
                  <Td className="font-mono">{b.productSku}</Td>
                  <Td>{b.productName}</Td>
                  <Td className={b.quantity === 0 ? "font-medium text-red-700" : "font-medium"}>{b.quantity}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
        <Card title="Recent movements">
          <ErrorBanner message={movements.error} />
          {movements.loading && <Loading />}
          {movements.data && movements.data.movements.length === 0 && <Empty>No movements.</Empty>}
          {movements.data && movements.data.movements.length > 0 && (
            <Table head={["Time", "Type", "Warehouse", "SKU", "Qty", "By"]}>
              {movements.data.movements.map((m) => (
                <tr key={m.id}>
                  <Td className="whitespace-nowrap text-slate-600">{dateTime(m.createdAt)}</Td>
                  <Td>
                    {m.movementType === MovementType.RECEIPT ? <Badge tone="green">RECEIPT</Badge> : <Badge tone="amber">ISSUE</Badge>}
                  </Td>
                  <Td className="font-mono">{m.warehouseCode}</Td>
                  <Td className="font-mono">{m.productSku}</Td>
                  <Td>{m.quantity}</Td>
                  <Td className="text-slate-600">{m.createdByEmail}</Td>
                </tr>
              ))}
            </Table>
          )}
        </Card>
      </div>
    </>
  );
}
