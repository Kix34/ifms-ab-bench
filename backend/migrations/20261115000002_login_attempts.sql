-- Brute-force protection: failed login attempts per normalized e-mail.
-- Keyed by e-mail (not user id) so unknown accounts are throttled identically
-- (the lockout response does not reveal whether an account exists).
CREATE TABLE login_attempts (
    email           text PRIMARY KEY CHECK (length(email) BETWEEN 1 AND 254),
    failed_count    integer NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
    last_failed_at  timestamptz NOT NULL DEFAULT now(),
    locked_until    timestamptz NULL
);
CREATE INDEX login_attempts_locked_until_idx ON login_attempts (locked_until);
