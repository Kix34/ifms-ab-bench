import type { ReactNode } from "react";
import { Role } from "../gen/ifms/v1/auth_pb";
import { useAuth } from "../auth/AuthContext";
import { useCan, type PermissionCode } from "../auth/permissions";
import { href, type Route } from "../lib/route";
import { useNow } from "../lib/useNow";

const NAV: { route: Route; label: string; perm: PermissionCode }[] = [
  { route: { page: "dashboard" }, label: "Dashboard", perm: "products:read" },
  { route: { page: "products" }, label: "Products", perm: "products:read" },
  { route: { page: "warehouses" }, label: "Warehouses", perm: "warehouses:read" },
  { route: { page: "inventory" }, label: "Inventory", perm: "inventory:read" },
  { route: { page: "orders" }, label: "Orders", perm: "orders:read" },
  { route: { page: "documents" }, label: "Documents", perm: "files:read" },
  { route: { page: "audit" }, label: "Audit Log", perm: "audit:read" },
  { route: { page: "users" }, label: "Users", perm: "users:manage" },
];

export function roleName(role: Role): string {
  return Role[role] ?? "UNKNOWN";
}

export function Layout({ current, children }: { current: Route["page"]; children: ReactNode }) {
  const { session, logout } = useAuth();
  const can = useCan();
  const now = useNow(1000);
  if (!session) return null;
  const user = session.user;
  const secondsLeft = Math.max(0, Math.floor((session.expiresAt - now) / 1000));
  const active = current === "order" ? "orders" : current;

  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <span className="font-semibold">IFMS</span>
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span className="font-medium" data-testid="current-org">
              {user.organizationName}
            </span>
            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-white" data-testid="current-role">
              {roleName(user.role)}
            </span>
            <a href={href({ page: "account" })} className="text-slate-600 underline-offset-2 hover:underline" title="Account: change password">
              {user.email}
            </a>
            <span className="text-xs text-slate-500" title="Access token lifetime (no refresh tokens)">
              session {Math.floor(secondsLeft / 60)}:{String(secondsLeft % 60).padStart(2, "0")}
            </span>
            <button
              type="button"
              onClick={() => void logout()}
              className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-50"
            >
              Sign out
            </button>
          </div>
        </div>
        <nav className="mx-auto flex max-w-6xl gap-1 overflow-x-auto px-4">
          {NAV.filter((n) => can(n.perm)).map((n) => (
            <a
              key={n.route.page}
              href={href(n.route)}
              className={`border-b-2 px-3 py-2 text-sm ${
                active === n.route.page
                  ? "border-slate-800 font-medium text-slate-900"
                  : "border-transparent text-slate-600 hover:text-slate-900"
              }`}
            >
              {n.label}
            </a>
          ))}
        </nav>
      </header>
      <main className="mx-auto max-w-6xl p-4">{children}</main>
    </div>
  );
}
