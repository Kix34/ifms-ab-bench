-- E-mail one-time codes (ASVS 5.0.0 V6.6: out-of-band authentication) for:
--   login       second factor after a correct password (users.mfa_enabled);
--   mfa_enable  proof of mailbox ownership before MFA is switched on;
--   register    self-registration of a new organization and its administrator.
-- Only an Argon2id hash of the code with a random salt is stored (V6.5.2: a 6-digit code has
-- far less than 112 bits of entropy, so a password hashing algorithm is required). A code is
-- bound to its id (V6.6.2), single-use,
-- expires after 10 minutes and dies after 5 wrong attempts; issuing a new code for the same
-- e-mail and purpose invalidates the previous one.
ALTER TABLE users
    ADD COLUMN mfa_enabled boolean NOT NULL DEFAULT false;

CREATE TABLE email_codes (
    id          uuid PRIMARY KEY,
    purpose     text NOT NULL CHECK (purpose IN ('login', 'mfa_enable', 'register')),
    user_id     uuid REFERENCES users (id) ON DELETE CASCADE,
    email       text NOT NULL,
    code_hash   text NOT NULL,
    -- register only: organization, display name and the Argon2id hash of the chosen
    -- password until the code is confirmed (cleared when the code is consumed).
    payload     jsonb,
    attempts    integer NOT NULL DEFAULT 0,
    expires_at  timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((purpose = 'register') = (user_id IS NULL))
);

CREATE INDEX email_codes_email_purpose_created ON email_codes (email, purpose, created_at);
