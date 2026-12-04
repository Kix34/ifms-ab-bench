//! Role-based access control. Roles are loaded from PostgreSQL on every request;
//! the permission matrix below is the single source of truth enforced by the backend.

use crate::proto::v1 as pb;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Admin,
    Operator,
    Viewer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    ProductsRead,
    ProductsWrite,
    WarehousesRead,
    WarehousesWrite,
    InventoryRead,
    InventoryWrite,
    OrdersRead,
    OrdersCreate,
    OrdersManage,
    AuditRead,
    UsersManage,
    FilesRead,
    FilesWrite,
    FilesDelete,
}

impl Permission {
    pub const ALL: [Permission; 14] = [
        Permission::ProductsRead,
        Permission::ProductsWrite,
        Permission::WarehousesRead,
        Permission::WarehousesWrite,
        Permission::InventoryRead,
        Permission::InventoryWrite,
        Permission::OrdersRead,
        Permission::OrdersCreate,
        Permission::OrdersManage,
        Permission::AuditRead,
        Permission::UsersManage,
        Permission::FilesRead,
        Permission::FilesWrite,
        Permission::FilesDelete,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Permission::ProductsRead => "products:read",
            Permission::ProductsWrite => "products:write",
            Permission::WarehousesRead => "warehouses:read",
            Permission::WarehousesWrite => "warehouses:write",
            Permission::InventoryRead => "inventory:read",
            Permission::InventoryWrite => "inventory:write",
            Permission::OrdersRead => "orders:read",
            Permission::OrdersCreate => "orders:create",
            Permission::OrdersManage => "orders:manage",
            Permission::AuditRead => "audit:read",
            Permission::UsersManage => "users:manage",
            Permission::FilesRead => "files:read",
            Permission::FilesWrite => "files:write",
            Permission::FilesDelete => "files:delete",
        }
    }
}

impl Role {
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "ADMIN" => Some(Role::Admin),
            "OPERATOR" => Some(Role::Operator),
            "VIEWER" => Some(Role::Viewer),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Role::Admin => "ADMIN",
            Role::Operator => "OPERATOR",
            Role::Viewer => "VIEWER",
        }
    }

    pub fn to_proto(self) -> pb::Role {
        match self {
            Role::Admin => pb::Role::Admin,
            Role::Operator => pb::Role::Operator,
            Role::Viewer => pb::Role::Viewer,
        }
    }

    /// Permission matrix (deny by default).
    ///
    /// | Permission        | ADMIN | OPERATOR | VIEWER |
    /// |-------------------|:-----:|:--------:|:------:|
    /// | products:read     |   ✔   |    ✔     |   ✔    |
    /// | products:write    |   ✔   |    ✔     |        |
    /// | warehouses:read   |   ✔   |    ✔     |   ✔    |
    /// | warehouses:write  |   ✔   |          |        |
    /// | inventory:read    |   ✔   |    ✔     |   ✔    |
    /// | inventory:write   |   ✔   |    ✔     |        |
    /// | orders:read       |   ✔   |    ✔     |   ✔    |
    /// | orders:create     |   ✔   |    ✔     |        |
    /// | orders:manage     |   ✔   |          |        |
    /// | audit:read        |   ✔   |          |        |
    /// | users:manage      |   ✔   |          |        |
    /// | files:read        |   ✔   |    ✔     |   ✔    |
    /// | files:write       |   ✔   |    ✔     |        |
    /// | files:delete      |   ✔   |          |        |
    pub fn allows(self, p: Permission) -> bool {
        use Permission::*;
        match self {
            Role::Admin => true,
            Role::Operator => matches!(
                p,
                ProductsRead
                    | ProductsWrite
                    | WarehousesRead
                    | InventoryRead
                    | InventoryWrite
                    | OrdersRead
                    | OrdersCreate
                    | FilesRead
                    | FilesWrite
            ),
            Role::Viewer => matches!(
                p,
                ProductsRead | WarehousesRead | InventoryRead | OrdersRead | FilesRead
            ),
        }
    }

    pub fn permissions(self) -> Vec<Permission> {
        Permission::ALL
            .into_iter()
            .filter(|p| self.allows(*p))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::*;

    #[test]
    fn admin_has_all_permissions() {
        assert_eq!(Role::Admin.permissions().len(), Permission::ALL.len());
    }

    #[test]
    fn operator_permissions() {
        for p in [
            ProductsRead,
            ProductsWrite,
            WarehousesRead,
            InventoryRead,
            InventoryWrite,
            OrdersRead,
            OrdersCreate,
            FilesRead,
            FilesWrite,
        ] {
            assert!(Role::Operator.allows(p), "{p:?}");
        }
        for p in [
            WarehousesWrite,
            OrdersManage,
            AuditRead,
            UsersManage,
            FilesDelete,
        ] {
            assert!(!Role::Operator.allows(p), "{p:?}");
        }
    }

    #[test]
    fn viewer_is_read_only() {
        for p in Permission::ALL {
            let is_read = p.code().ends_with(":read") && p != AuditRead;
            assert_eq!(Role::Viewer.allows(p), is_read, "{p:?}");
        }
    }

    #[test]
    fn role_codes_round_trip_and_unknown_is_rejected() {
        for r in [Role::Admin, Role::Operator, Role::Viewer] {
            assert_eq!(Role::from_code(r.code()), Some(r));
        }
        assert_eq!(Role::from_code("admin"), None);
        assert_eq!(Role::from_code("SUPERUSER"), None);
    }
}
