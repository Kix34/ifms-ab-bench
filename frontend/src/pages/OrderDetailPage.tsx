import { useCallback, useState } from "react";
import { OrderStatus } from "../gen/ifms/v1/orders_pb";
import { api } from "../api/clients";
import { describeError } from "../api/errors";
import { useCan } from "../auth/permissions";
import { useAsync } from "../lib/useAsync";
import { dateTime, money } from "../lib/format";
import { href } from "../lib/route";
import { Button, Card, ErrorBanner, Loading, PageHeader, SuccessBanner, Table, Td } from "../components/ui";
import { StatusBadge } from "./OrdersPage";

// Mirrors the backend transition rules (the server re-validates every change).
const NEXT: Partial<Record<OrderStatus, { to: OrderStatus; label: string; variant: "primary" | "danger" }[]>> = {
  [OrderStatus.NEW]: [
    { to: OrderStatus.CONFIRMED, label: "Confirm", variant: "primary" },
    { to: OrderStatus.CANCELLED, label: "Cancel order", variant: "danger" },
  ],
  [OrderStatus.CONFIRMED]: [
    { to: OrderStatus.COMPLETED, label: "Complete (issue stock)", variant: "primary" },
    { to: OrderStatus.CANCELLED, label: "Cancel order", variant: "danger" },
  ],
};

export function OrderDetailPage({ id }: { id: string }) {
  const can = useCan();
  const load = useCallback(() => api.orders.getOrder({ id }), [id]);
  const { data, error, loading, reload } = useAsync(load);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const order = data?.order;

  async function change(to: OrderStatus) {
    setBusy(true);
    setActionError(null);
    try {
      await api.orders.changeOrderStatus({ id, status: to });
      setNotice(`Status changed to ${OrderStatus[to]}.`);
      reload();
    } catch (err) {
      setActionError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader title={order ? `Order ${order.orderNumber}` : "Order"}>
        <a href={href({ page: "orders" })} className="rounded border border-slate-300 bg-white px-3 py-1.5 text-sm hover:bg-slate-50">
          Back to orders
        </a>
      </PageHeader>
      <ErrorBanner message={error} />
      <ErrorBanner message={actionError} />
      <SuccessBanner message={notice} />
      {loading && <Loading />}
      {order && (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card title="Details">
            <dl className="grid grid-cols-2 gap-y-1 text-sm">
              <dt className="text-slate-500">Status</dt>
              <dd>
                <StatusBadge status={order.status} />
              </dd>
              <dt className="text-slate-500">Warehouse</dt>
              <dd className="font-mono">{order.warehouseCode}</dd>
              <dt className="text-slate-500">Total</dt>
              <dd>{money(order.totalCents)}</dd>
              <dt className="text-slate-500">Created by</dt>
              <dd>{order.createdByEmail}</dd>
              <dt className="text-slate-500">Created</dt>
              <dd>{dateTime(order.createdAt)}</dd>
              <dt className="text-slate-500">Updated</dt>
              <dd>{dateTime(order.updatedAt)}</dd>
            </dl>
            {can("orders:manage") && (NEXT[order.status]?.length ?? 0) > 0 && (
              <div className="mt-4 flex flex-wrap gap-2">
                {NEXT[order.status]!.map((n) => (
                  <Button key={n.to} variant={n.variant} disabled={busy} onClick={() => void change(n.to)}>
                    {n.label}
                  </Button>
                ))}
              </div>
            )}
          </Card>
          <div className="lg:col-span-2">
            <Card title="Items">
              <Table head={["SKU", "Product", "Quantity", "Unit price", "Line total"]}>
                {order.items.map((i) => (
                  <tr key={i.id}>
                    <Td className="font-mono">{i.productSku}</Td>
                    <Td>{i.productName}</Td>
                    <Td>{i.quantity}</Td>
                    <Td>{money(i.unitPriceCents)}</Td>
                    <Td>{money(i.unitPriceCents * BigInt(i.quantity))}</Td>
                  </tr>
                ))}
              </Table>
            </Card>
          </div>
        </div>
      )}
    </>
  );
}
