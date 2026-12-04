-- Brute-force protection keyed by (e-mail, client IP) instead of e-mail alone
-- (ASVS 5.0.0 V6.1.1/V6.3.1): failures from one address lock only that address for that
-- account, so a third party cannot lock a legitimate user out from elsewhere (malicious
-- account lockout). Request-rate limiting per IP is done in nginx (limit_req).
-- Existing counters are short-lived (15-minute window), so they are simply discarded.
DELETE FROM login_attempts;
ALTER TABLE login_attempts DROP CONSTRAINT login_attempts_pkey;
ALTER TABLE login_attempts
    ADD COLUMN client_ip text NOT NULL CHECK (length(client_ip) BETWEEN 1 AND 64);
ALTER TABLE login_attempts ADD PRIMARY KEY (email, client_ip);
