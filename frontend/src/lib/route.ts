import { useSyncExternalStore } from "react";

// Minimal hash router (no extra dependency): #/products, #/orders/<id>, ...
export type Route =
  | { page: "dashboard" }
  | { page: "products" }
  | { page: "warehouses" }
  | { page: "inventory" }
  | { page: "orders" }
  | { page: "order"; id: string }
  | { page: "audit" }
  | { page: "users" }
  | { page: "documents" }
  | { page: "account" }
  | { page: "register" };

export function parseRoute(hash: string): Route {
  const [, page, id] = hash.replace(/^#/, "").split("/");
  switch (page) {
    case "products":
    case "warehouses":
    case "inventory":
    case "audit":
    case "users":
    case "documents":
    case "account":
    case "register":
      return { page };
    case "orders":
      return id ? { page: "order", id: decodeURIComponent(id) } : { page: "orders" };
    default:
      return { page: "dashboard" };
  }
}

function subscribe(cb: () => void) {
  window.addEventListener("hashchange", cb);
  return () => window.removeEventListener("hashchange", cb);
}

export function useRoute(): Route {
  const hash = useSyncExternalStore(subscribe, () => window.location.hash);
  return parseRoute(hash);
}

export function href(route: Route): string {
  return route.page === "order" ? `#/orders/${encodeURIComponent(route.id)}` : `#/${route.page}`;
}
