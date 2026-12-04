import { useCallback } from "react";
import { api } from "../api/clients";
import { useAsync } from "../lib/useAsync";
import { Card, ErrorBanner, Loading, PageHeader } from "../components/ui";
import { HealthCard } from "../components/HealthCard";

function Stat({ label, value, testId }: { label: string; value: bigint | undefined; testId: string }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
      <p className="text-sm text-slate-500">{label}</p>
      <p className="mt-1 text-2xl font-semibold" data-testid={testId}>
        {value === undefined ? "–" : value.toLocaleString()}
      </p>
    </div>
  );
}

export function DashboardPage() {
  const load = useCallback(() => api.dashboard.getDashboardStats({}), []);
  const { data, error, loading } = useAsync(load);

  return (
    <>
      <PageHeader title="Dashboard" />
      <ErrorBanner message={error} />
      {loading && <Loading />}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3">
        <Stat label="Total products" value={data?.productCount} testId="stat-products" />
        <Stat label="Warehouses" value={data?.warehouseCount} testId="stat-warehouses" />
        <Stat label="Inventory records" value={data?.inventoryRecordCount} testId="stat-inventory" />
        <Stat label="Orders" value={data?.orderCount} testId="stat-orders" />
        <Stat label="Units in stock" value={data?.totalUnitsInStock} testId="stat-units" />
        <Stat label="Open orders" value={data?.openOrderCount} testId="stat-open-orders" />
      </div>
      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <HealthCard />
        <Card title="About">
          <p className="text-sm text-slate-600">
            Statistics are calculated for your organization only. Available actions depend on your
            role; the server enforces all permissions.
          </p>
        </Card>
      </div>
    </>
  );
}
