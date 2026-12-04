-- Password reuse protection (ASVS 5.0.0 V6.4.1): a password change may not reuse the current
-- password (this also covers an administrator-issued initial password) or the one before it.
-- Holds the Argon2id hash that was replaced by the latest password change.
ALTER TABLE users
    ADD COLUMN previous_password_hash text;
