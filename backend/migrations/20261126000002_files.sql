-- Uploaded documents. Metadata lives in PostgreSQL; content is stored on a dedicated volume
-- under a server-generated name (storage_key), never under the client-supplied file name.
CREATE TABLE files (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  uuid NOT NULL REFERENCES organizations (id),
    uploaded_by      uuid NOT NULL REFERENCES users (id),
    original_name    text NOT NULL CHECK (length(original_name) BETWEEN 1 AND 255),
    storage_key      text NOT NULL UNIQUE,
    content_type     text NOT NULL,
    size_bytes       bigint NOT NULL CHECK (size_bytes > 0),
    sha256           text NOT NULL CHECK (length(sha256) = 64),
    created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX files_organization_idx ON files (organization_id, created_at DESC);
