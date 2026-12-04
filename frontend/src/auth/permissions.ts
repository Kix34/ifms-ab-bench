import { useAuth } from "./AuthContext";

// Permission codes returned by the backend (CurrentUser.permissions).
// Used ONLY to hide UI actions; the backend enforces every permission itself.
export type PermissionCode =
  | "products:read"
  | "products:write"
  | "warehouses:read"
  | "warehouses:write"
  | "inventory:read"
  | "inventory:write"
  | "orders:read"
  | "orders:create"
  | "orders:manage"
  | "audit:read"
  | "users:manage"
  | "files:read"
  | "files:write"
  | "files:delete";

export function useCan(): (p: PermissionCode) => boolean {
  const { session } = useAuth();
  const granted = session?.user.permissions ?? [];
  return (p) => granted.includes(p);
}
