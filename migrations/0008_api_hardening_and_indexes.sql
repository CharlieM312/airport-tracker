-- 1. Add scopes column to Personal Access Tokens / API keys (least-privilege defaults)
ALTER TABLE user_api_keys ADD COLUMN scopes TEXT NOT NULL DEFAULT 'visits:write,account:read';

-- 2. Track WebAuthn authenticator signature counter to detect cloned keys
ALTER TABLE user_passkeys ADD COLUMN sign_count INTEGER NOT NULL DEFAULT 0;

-- 3. Spatial bounding-box index for fast GPS nearest-airport lookups
CREATE INDEX IF NOT EXISTS idx_airports_lat_lon
ON airports (latitude, longitude);

-- 4. Keyset pagination indexes on (visit_date DESC, id DESC) so same-day flights are never skipped
CREATE INDEX IF NOT EXISTS idx_visits_date_id
ON airport_visits (visit_date DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_visits_user_date_id
ON airport_visits (username, visit_date DESC, id DESC);
