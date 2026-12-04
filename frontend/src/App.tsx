import { AuthProvider } from "./auth/AuthProvider";
import { useAuth } from "./auth/AuthContext";
import { useCan } from "./auth/permissions";
import { useRoute } from "./lib/route";
import { Layout } from "./components/Layout";
import { LabBanner } from "./components/LabBanner";
import { ErrorBanner } from "./components/ui";
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import { DashboardPage } from "./pages/DashboardPage";
import { ProductsPage } from "./pages/ProductsPage";
import { WarehousesPage } from "./pages/WarehousesPage";
import { InventoryPage } from "./pages/InventoryPage";
import { OrdersPage } from "./pages/OrdersPage";
import { OrderDetailPage } from "./pages/OrderDetailPage";
import { AuditPage } from "./pages/AuditPage";
import { UsersPage } from "./pages/UsersPage";
import { AccountPage } from "./pages/AccountPage";
import { DocumentsPage } from "./pages/DocumentsPage";

function Pages() {
  const route = useRoute();
  const can = useCan();
  const { session } = useAuth();
  // An account with an initial password may do nothing else until it is changed
  // (the backend enforces the same rule).
  if (session?.user.mustChangePassword) {
    return (
      <Layout current="account">
        <AccountPage forced />
      </Layout>
    );
  }
  let content;
  switch (route.page) {
    case "products":
      content = <ProductsPage />;
      break;
    case "warehouses":
      content = <WarehousesPage />;
      break;
    case "inventory":
      content = <InventoryPage />;
      break;
    case "orders":
      content = <OrdersPage />;
      break;
    case "order":
      content = <OrderDetailPage key={route.id} id={route.id} />;
      break;
    case "audit":
      // UI hint only: the backend rejects the RPC for non-admins anyway.
      content = can("audit:read") ? <AuditPage /> : <ErrorBanner message="You do not have permission to view the audit log." />;
      break;
    case "users":
      content = can("users:manage") ? <UsersPage /> : <ErrorBanner message="You do not have permission to manage users." />;
      break;
    case "account":
      content = <AccountPage />;
      break;
    case "documents":
      content = <DocumentsPage />;
      break;
    default:
      content = <DashboardPage />;
  }
  return <Layout current={route.page}>{content}</Layout>;
}

function Gate() {
  const { session, ready } = useAuth();
  const route = useRoute();
  if (!ready) return null; // restoring the session from the HttpOnly cookie
  if (session) return <Pages />;
  return route.page === "register" ? <RegisterPage /> : <LoginPage />;
}

export default function App() {
  return (
    <AuthProvider>
      <LabBanner />
      <Gate />
    </AuthProvider>
  );
}
