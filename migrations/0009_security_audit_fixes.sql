-- 1. Track last consumed RFC 6238 30-second TOTP counter step to prevent OTP replay within the 90s drift window
ALTER TABLE users ADD COLUMN last_totp_step INTEGER;

-- 2. Clear legacy unrevokable session_token and single-slot webauthn_challenge columns on users
UPDATE users SET session_token = NULL WHERE session_token IS NOT NULL;
UPDATE users SET webauthn_challenge = NULL WHERE webauthn_challenge IS NOT NULL;

-- 3. Short-lived, per-ceremony WebAuthn challenges with 5-minute TTL and pinned rp_id
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  challenge TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
  ceremony TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  password_verified INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_username ON webauthn_challenges (username);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges (expires_at);

-- 4. Bind OIDC id_token nonce values to one-time OAuth CSRF state records
ALTER TABLE oauth_states ADD COLUMN nonce TEXT;
