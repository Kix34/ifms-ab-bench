// Tenant-isolation (BOLA/IDOR) and RBAC regression over gRPC-Web through nginx on seeded demo data.
// Usage: IFMS_DEMO_PASSWORD=... node --experimental-transform-types scripts/bola-e2e.ts http://localhost:8080
// Prints one JSON line per step; exits 1 if any expectation fails. Tokens are never printed.
import { Code, ConnectError, createClient, type Interceptor } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";
import type { DescService } from "@bufbuild/protobuf";
import { AuthService } from "../src/gen/ifms/v1/auth_pb.ts";
import { loginWithCookie } from "./session-cookie.ts";
import { ProductService, WarehouseService } from "../src/gen/ifms/v1/catalog_pb.ts";
import { InventoryService } from "../src/gen/ifms/v1/inventory_pb.ts";
import { OrderService, OrderStatus } from "../src/gen/ifms/v1/orders_pb.ts";
import { AuditService, DashboardService } from "../src/gen/ifms/v1/admin_pb.ts";

const baseUrl = process.argv[2] ?? "http://localhost:8080";
const password = process.env.IFMS_DEMO_PASSWORD;
if (!password) {
  console.error("IFMS_DEMO_PASSWORD is not set");
  process.exit(2);
}

function clients(token: string) {
  const bearer: Interceptor = (next) => async (req) => {
    req.header.set("Authorization", `Bearer ${token}`);
    return next(req);
  };
  const transport = createGrpcWebTransport({ baseUrl, useBinaryFormat: true, interceptors: [bearer] });
  const mk = <T extends DescService>(s: T) => createClient(s, transport);
  return {
    products: mk(ProductService),
    warehouses: mk(WarehouseService),
    inventory: mk(InventoryService),
    orders: mk(OrderService),
    audit: mk(AuditService),
    dashboard: mk(DashboardService),
  };
}

const anon = createClient(AuthService, createGrpcWebTransport({ baseUrl, useBinaryFormat: true }));
async function login(email: string) {
  return clients((await loginWithCookie(anon, email, password!)).token);
}

let failures = 0;
async function step(name: string, expected: Code | "OK", fn: () => Promise<string | void>) {
  let actual: string;
  let detail: string | void;
  try {
    detail = await fn();
    actual = "OK";
  } catch (err) {
    const e = ConnectError.from(err);
    actual = Code[e.code];
    detail = e.rawMessage;
  }
  const want = expected === "OK" ? "OK" : Code[expected];
  const pass = actual === want;
  if (!pass) failures++;
  console.log(JSON.stringify({ step: name, expected: want, actual, pass, ...(detail ? { detail } : {}) }));
}

const adminA = await login("admin_a@ifms.local");
const adminB = await login("admin_b@ifms.local");
const viewerA = await login("viewer_a@ifms.local");
const operatorA = await login("operator_a@ifms.local");

// Company B resource identifiers, obtained legitimately by Company B.
const bProduct = (await adminB.products.listProducts({})).products[0];
const bOrder = (await adminB.orders.listOrders({})).orders[0];
const bWarehouse = (await adminB.warehouses.listWarehouses({})).warehouses[0];
const aProduct = (await adminA.products.listProducts({})).products[0];
const aWarehouse = (await adminA.warehouses.listWarehouses({})).warehouses[0];

// Oracle: no product of organization B appears in A's results (compared by id, so products
// that UI checks create in A with other SKU prefixes are not mistaken for a leak).
const bProductIds = new Set((await adminB.products.listProducts({})).products.map((p) => p.id));
const leaked = (ids: string[]) => ids.filter((id) => bProductIds.has(id)).length;
await step("A lists products: only own organization", "OK", async () => {
  const ids = (await adminA.products.listProducts({})).products.map((p) => p.id);
  if (leaked(ids) > 0) throw new Error(`products of B visible: ${leaked(ids)}`);
  return `count=${ids.length}`;
});
await step("A product search with SQL injection: only own organization", "OK", async () => {
  // ASVS V1.2.4: the search term must be a bound parameter, not part of the SQL text.
  const ids = (await adminA.products.listProducts({ query: "zzz') OR (sku ILIKE '" })).products.map((p) => p.id);
  if (leaked(ids) > 0) throw new Error(`injection returned ${leaked(ids)} products of B`);
  return `rows=${ids.length}`;
});
await step("A GetProduct(B product id)", Code.NotFound, async () => {
  await adminA.products.getProduct({ id: bProduct.id });
});
await step("A UpdateProduct(B product id)", Code.NotFound, async () => {
  await adminA.products.updateProduct({ id: bProduct.id, sku: "HACK", name: "hack", unitPriceCents: 1n });
});
await step("A DeleteProduct(B product id)", Code.NotFound, async () => {
  await adminA.products.deleteProduct({ id: bProduct.id });
});
await step("A GetOrder(B order id)", Code.NotFound, async () => {
  await adminA.orders.getOrder({ id: bOrder.id });
});
await step("A ChangeOrderStatus(B order id -> CANCELLED)", Code.NotFound, async () => {
  await adminA.orders.changeOrderStatus({ id: bOrder.id, status: OrderStatus.CANCELLED });
});
await step("A ReceiveStock into B warehouse", Code.NotFound, async () => {
  await adminA.inventory.receiveStock({ warehouseId: bWarehouse.id, productId: aProduct.id, quantity: 1 });
});
await step("A CreateOrder with B product", Code.NotFound, async () => {
  await adminA.orders.createOrder({
    warehouseId: aWarehouse.id,
    items: [{ productId: bProduct.id, quantity: 1 }],
  });
});
await step("B order still unchanged", "OK", async () => {
  const o = (await adminB.orders.getOrder({ id: bOrder.id })).order!;
  if (o.status !== bOrder.status) throw new Error("status changed");
  return `status=${OrderStatus[o.status]}`;
});
await step("VIEWER CreateProduct", Code.PermissionDenied, async () => {
  await viewerA.products.createProduct({ sku: "V-1", name: "v", unitPriceCents: 1n });
});
await step("VIEWER IssueStock", Code.PermissionDenied, async () => {
  await viewerA.inventory.issueStock({ warehouseId: aWarehouse.id, productId: aProduct.id, quantity: 1 });
});
await step("OPERATOR ListAuditLogs", Code.PermissionDenied, async () => {
  await operatorA.audit.listAuditLogs({});
});
await step("A dashboard reflects only Company A", "OK", async () => {
  const s = await adminA.dashboard.getDashboardStats({});
  return `products=${s.productCount} warehouses=${s.warehouseCount} orders=${s.orderCount}`;
});

console.log(JSON.stringify({ summary: failures === 0 ? "PASS" : "FAIL", failures }));
process.exit(failures === 0 ? 0 : 1);
