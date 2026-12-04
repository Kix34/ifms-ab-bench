import { client } from "./transport";
import { AuthService } from "../gen/ifms/v1/auth_pb";
import { ProductService, WarehouseService } from "../gen/ifms/v1/catalog_pb";
import { InventoryService } from "../gen/ifms/v1/inventory_pb";
import { OrderService } from "../gen/ifms/v1/orders_pb";
import { AuditService, DashboardService } from "../gen/ifms/v1/admin_pb";
import { UserService } from "../gen/ifms/v1/users_pb";
import { FileService } from "../gen/ifms/v1/files_pb";

// Typed gRPC-Web clients; all share one transport (authentication = HttpOnly session cookie).
export const api = {
  auth: client(AuthService),
  products: client(ProductService),
  warehouses: client(WarehouseService),
  inventory: client(InventoryService),
  orders: client(OrderService),
  audit: client(AuditService),
  dashboard: client(DashboardService),
  users: client(UserService),
  files: client(FileService),
};
