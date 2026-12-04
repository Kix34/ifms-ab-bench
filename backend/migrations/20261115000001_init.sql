-- IFMS initial schema.
-- Tenant isolation is enforced in application code AND at the database level:
-- composite foreign keys (organization_id, <ref>_id) prevent linking rows
-- to resources owned by another organization.

CREATE TABLE organizations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 200),
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (
    id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    code  text NOT NULL UNIQUE CHECK (code IN ('ADMIN', 'OPERATOR', 'VIEWER'))
);

INSERT INTO roles (code) VALUES ('ADMIN'), ('OPERATOR'), ('VIEWER');

CREATE TABLE users (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  uuid NOT NULL REFERENCES organizations (id),
    role_id          uuid NOT NULL REFERENCES roles (id),
    email            text NOT NULL UNIQUE
                     CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
    password_hash    text NOT NULL,
    display_name     text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    is_active        boolean NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX users_organization_idx ON users (organization_id);

CREATE TABLE products (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id   uuid NOT NULL REFERENCES organizations (id),
    sku               text NOT NULL CHECK (length(sku) BETWEEN 1 AND 64),
    name              text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    description       text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    unit_price_cents  bigint NOT NULL DEFAULT 0 CHECK (unit_price_cents >= 0),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, sku),
    UNIQUE (organization_id, id)
);
CREATE INDEX products_organization_idx ON products (organization_id);

CREATE TABLE warehouses (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  uuid NOT NULL REFERENCES organizations (id),
    code             text NOT NULL CHECK (length(code) BETWEEN 1 AND 32),
    name             text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, code),
    UNIQUE (organization_id, id)
);
CREATE INDEX warehouses_organization_idx ON warehouses (organization_id);

CREATE TABLE inventory_balances (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  uuid NOT NULL REFERENCES organizations (id),
    warehouse_id     uuid NOT NULL,
    product_id       uuid NOT NULL,
    quantity         integer NOT NULL DEFAULT 0 CHECK (quantity >= 0), -- negative stock prevention
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (warehouse_id, product_id),
    FOREIGN KEY (organization_id, warehouse_id) REFERENCES warehouses (organization_id, id),
    FOREIGN KEY (organization_id, product_id) REFERENCES products (organization_id, id)
);
CREATE INDEX inventory_balances_organization_idx ON inventory_balances (organization_id);
CREATE INDEX inventory_balances_product_idx ON inventory_balances (product_id);

CREATE TABLE orders (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  uuid NOT NULL REFERENCES organizations (id),
    order_number     text NOT NULL CHECK (length(order_number) BETWEEN 1 AND 32),
    warehouse_id     uuid NOT NULL,
    status           text NOT NULL DEFAULT 'NEW'
                     CHECK (status IN ('NEW', 'CONFIRMED', 'COMPLETED', 'CANCELLED')),
    created_by       uuid NOT NULL REFERENCES users (id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, order_number),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, warehouse_id) REFERENCES warehouses (organization_id, id)
);
CREATE INDEX orders_organization_status_idx ON orders (organization_id, status);
CREATE INDEX orders_organization_created_idx ON orders (organization_id, created_at DESC);

CREATE TABLE order_items (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id   uuid NOT NULL REFERENCES organizations (id),
    order_id          uuid NOT NULL,
    product_id        uuid NOT NULL,
    quantity          integer NOT NULL CHECK (quantity > 0),
    unit_price_cents  bigint NOT NULL CHECK (unit_price_cents >= 0),
    UNIQUE (order_id, product_id),
    FOREIGN KEY (organization_id, order_id) REFERENCES orders (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, product_id) REFERENCES products (organization_id, id)
);
CREATE INDEX order_items_organization_idx ON order_items (organization_id);
CREATE INDEX order_items_product_idx ON order_items (product_id);

CREATE TABLE stock_movements (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  uuid NOT NULL REFERENCES organizations (id),
    warehouse_id     uuid NOT NULL,
    product_id       uuid NOT NULL,
    movement_type    text NOT NULL CHECK (movement_type IN ('RECEIPT', 'ISSUE')),
    quantity         integer NOT NULL CHECK (quantity > 0),
    order_id         uuid NULL,
    note             text NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    created_by       uuid NOT NULL REFERENCES users (id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, warehouse_id) REFERENCES warehouses (organization_id, id),
    FOREIGN KEY (organization_id, product_id) REFERENCES products (organization_id, id),
    FOREIGN KEY (organization_id, order_id) REFERENCES orders (organization_id, id)
);
CREATE INDEX stock_movements_organization_created_idx ON stock_movements (organization_id, created_at DESC);
CREATE INDEX stock_movements_product_idx ON stock_movements (product_id);

CREATE TABLE audit_logs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  uuid NULL REFERENCES organizations (id), -- NULL for unauthenticated events
    user_id          uuid NULL REFERENCES users (id),
    action           text NOT NULL CHECK (length(action) BETWEEN 1 AND 64),
    resource_type    text NOT NULL CHECK (length(resource_type) BETWEEN 1 AND 64),
    resource_id      uuid NULL,
    details          jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_organization_created_idx ON audit_logs (organization_id, created_at DESC);

CREATE TABLE revoked_tokens (
    jti         uuid PRIMARY KEY,
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX revoked_tokens_expires_idx ON revoked_tokens (expires_at);
