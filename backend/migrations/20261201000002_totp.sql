-- Second login factor: TOTP (RFC 6238, authenticator app) with one-time recovery codes.
-- It replaces the e-mailed login code; e-mail codes remain only for confirming a
-- self-registration (proof of the mailbox).
DELETE FROM email_codes WHERE purpose <> 'register';
ALTER TABLE email_codes DROP CONSTRAINT email_codes_purpose_check;
ALTER TABLE email_codes ADD CONSTRAINT email_codes_purpose_check CHECK (purpose = 'register');

-- E-mail MFA had no enrolled authenticator: such accounts must enrol TOTP again.
UPDATE users SET mfa_enabled = false;

-- TOTP secret, AES-256-GCM sealed with IFMS_TOTP_KEY (the server needs the secret itself,
-- so it cannot be hashed); totp_pending holds a secret during enrolment until the first
-- valid code proves that the app has it; totp_last_step blocks code reuse (V6.5.1).
ALTER TABLE users
    ADD COLUMN totp_secret bytea,
    ADD COLUMN totp_pending bytea,
    ADD COLUMN totp_last_step bigint,
    ADD CONSTRAINT users_mfa_requires_totp CHECK (NOT mfa_enabled OR totp_secret IS NOT NULL);

-- One-time recovery codes (lost phone): Argon2id hashes only (V6.5.2), each usable once.
CREATE TABLE recovery_codes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  text NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX recovery_codes_user ON recovery_codes (user_id);

-- Pending second step of a login: created after a correct password, bound to that login
-- (V6.6.2), valid 5 minutes, 5 attempts; failed attempts per user are also limited over
-- 15 minutes across challenges (V6.6.3).
CREATE TABLE login_challenges (
    id          uuid PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    attempts    integer NOT NULL DEFAULT 0,
    expires_at  timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX login_challenges_user_created ON login_challenges (user_id, created_at);
