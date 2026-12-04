-- User management: administrator-created accounts with an initial password that must be
-- changed at first login, password change, and invalidation of earlier sessions.
ALTER TABLE users
    ADD COLUMN must_change_password boolean NOT NULL DEFAULT false,
    -- Expiry of an administrator-issued initial password (NULL for user-set passwords).
    ADD COLUMN password_expires_at  timestamptz,
    ADD COLUMN password_changed_at  timestamptz,
    -- Tokens issued (iat) before this moment are rejected (set on password change).
    ADD COLUMN sessions_valid_after timestamptz,
    ADD COLUMN updated_at           timestamptz NOT NULL DEFAULT now();
