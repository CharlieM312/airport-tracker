# Airport Tracker API Documentation

Cloudflare Worker + D1 API for tracking airport visits, flight legs, airport reference coordinates, travel statistics, and session-token authentication.

## Authentication & Session Tokens

- **Login (`POST /api/login`)**: Validates `username` and `password` against the `users` table in D1, generates a unique `session_token` (`crypto.randomUUID()`), stores it on the user record, and returns `{ success: true, token, username }`.
- **Protected Write Endpoints** (`POST`, `PATCH`, `PUT`, `DELETE`): Require the session token in the `Authorization` header:
  ```http
  Authorization: Bearer <session_token>
  ```
  When authenticated with a session token, write endpoints automatically associate visits with the logged-in user's `username`.
- **Public Read Endpoints** (`GET`): Open access, cached at the Cloudflare edge (`Cache-Control: public, max-age=60, s-maxage=300, stale-while-revalidate=600`), and routed via the D1 Sessions API (`x-d1-bookmark` header) for Global Read Replication.
- **CORS**: All endpoints return `Access-Control-Allow-Origin: *` and handle `OPTIONS` preflight requests.

---

## Database Schema Overview

### `users`
| Column | Type | Description |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY` | Auto-incrementing user ID |
| `username` | `TEXT NOT NULL UNIQUE` | Unique username (e.g., `CharlieM312`) |
| `password` | `TEXT NOT NULL` | PBKDF2-SHA256 password hash (`pbkdf2$100000$<salt>$<hash>`; legacy plain text auto-upgrades on login; `''` for OAuth-only accounts) |
| `email` | `TEXT` | Optional user email address |
| `role` | `TEXT NOT NULL DEFAULT 'user'` | `'admin'` or `'user'` (`CharlieM312` / `id = 1` is `'admin'`) |
| `status` | `TEXT NOT NULL DEFAULT 'approved'` | `'pending'`, `'approved'`, or `'rejected'` (new OAuth / registered accounts start as `'pending'`) |
| `session_token` | `TEXT` | Most recent session token (kept alongside `user_sessions` for backwards compatibility) |
| `totp_secret` | `TEXT` | Active Base32 RFC 6238 TOTP secret for Microsoft / Yubico Authenticator |
| `totp_pending_secret` | `TEXT` | Unverified Base32 TOTP secret awaiting 6-digit code confirmation |
| `webauthn_challenge` | `TEXT` | Ephemeral WebAuthn challenge for registration or sign-in |
| `failed_login_attempts` | `INTEGER NOT NULL DEFAULT 0` | Consecutive failed password or TOTP login attempts |
| `locked_until` | `INTEGER` | Epoch ms timestamp until which login is locked (15 minutes after 5 consecutive failures) |
| `created_at` | `DATETIME` | Timestamp when the user was created |

### `user_sessions`
| Column | Type | Description |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY` | Auto-incrementing session ID |
| `username` | `TEXT NOT NULL` | Foreign key referencing `users(username) ON DELETE CASCADE ON UPDATE CASCADE` |
| `token` | `TEXT NOT NULL UNIQUE` | Bearer session token (`crypto.randomUUID()`) |
| `user_agent` | `TEXT` | Device / browser `User-Agent` string |
| `ip_address` | `TEXT` | Client IP from `CF-Connecting-IP` |
| `created_at` | `DATETIME` | Timestamp when the session was created |
| `last_used_at` | `DATETIME` | Timestamp when the session was last used on a protected endpoint |
| `expires_at` | `INTEGER NOT NULL` | Epoch ms expiration timestamp (30 days from login) |

### `user_api_keys`
| Column | Type | Description |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY` | Auto-incrementing API key ID |
| `username` | `TEXT NOT NULL` | Foreign key referencing `users(username) ON DELETE CASCADE ON UPDATE CASCADE` |
| `label` | `TEXT NOT NULL` | User-defined label (e.g., `iOS Shortcut`, `CLI Script`) |
| `key_prefix` | `TEXT NOT NULL` | Display prefix (`atk_7f9aB2c1...`) |
| `key_hash` | `TEXT NOT NULL UNIQUE` | SHA-256 hex digest of the raw `atk_...` key |
| `scopes` | `TEXT NOT NULL` | Comma-separated least-privilege scopes (`visits:write,account:read` by default; supports `account:write`, `admin`) |
| `created_at` | `DATETIME` | Timestamp when the key was created |
| `last_used_at` | `DATETIME` | Timestamp when the key was last used |
| `expires_at` | `INTEGER` | Optional epoch ms expiration timestamp |

### `user_oauth_accounts`
| Column | Type | Description |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY` | Auto-incrementing OAuth link ID |
| `username` | `TEXT NOT NULL` | Foreign key referencing `users(username) ON DELETE CASCADE ON UPDATE CASCADE` |
| `provider` | `TEXT NOT NULL` | `'github'`, `'google'`, `'microsoft'`, or `'apple'` |
| `provider_user_id` | `TEXT NOT NULL` | Unique subject/user ID (`sub`) from the OAuth provider |
| `email` | `TEXT` | Verified email address from the OAuth provider |
| `display_name` | `TEXT` | Display name or handle from the OAuth provider |
| `created_at` | `DATETIME` | Timestamp when the OAuth identity was linked |

### `user_passkeys`
| Column | Type | Description |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY` | Auto-incrementing passkey ID |
| `username` | `TEXT NOT NULL` | Foreign key referencing `users(username)` |
| `credential_id` | `TEXT NOT NULL UNIQUE` | Base64URL-encoded WebAuthn credential ID |
| `public_key` | `TEXT NOT NULL` | Base64URL-encoded SPKI (`ES256` or `RS256`) public key |
| `label` | `TEXT` | User-friendly name (e.g., `YubiKey 5 NFC`, `Security Key #1`) |
| `sign_count` | `INTEGER NOT NULL DEFAULT 0` | Monotonic WebAuthn authenticator signature counter |
| `created_at` | `DATETIME` | Timestamp when the passkey was registered |

### `airports` (Reference Table)
| Column | Type | Description |
| :--- | :--- | :--- |
| `iata_code` | `TEXT PRIMARY KEY` | 3-letter uppercase IATA code (e.g., `LHR`, `HAM`, `JFK`) |
| `name` | `TEXT NOT NULL` | Full airport name |
| `city` | `TEXT` | City / region served |
| `country` | `TEXT` | Country name |
| `latitude` | `REAL NOT NULL` | Decimal latitude |
| `longitude` | `REAL NOT NULL` | Decimal longitude |

### `airport_visits`
| Column | Type | Description |
| :--- | :--- | :--- |
| `id` | `INTEGER PRIMARY KEY` | Auto-incrementing visit ID |
| `iata_code` | `TEXT NOT NULL` | Foreign key referencing `airports(iata_code)` |
| `airport_name` | `TEXT` | Airport name (auto-populated from `airports` if omitted) |
| `visit_date` | `TEXT NOT NULL` | ISO date string (`YYYY-MM-DD`) |
| `username` | `TEXT NOT NULL` | User identifier (automatically set from the authenticated user) |
| `notes` | `TEXT` | Optional visit/flight notes |
| `origin_iata` | `TEXT` | Optional origin airport code referencing `airports(iata_code)` |
| `flight_number` | `TEXT` | Optional flight number (e.g., `BA968`) |
| `distance_km` | `REAL` | Great-circle distance in km (auto-calculated via Haversine when `origin_iata` is provided) |
| `created_at` | `DATETIME` | Timestamp when the record was created |

---

## Authentication Endpoints

### 1. `POST /api/login`
Validates credentials (and `totp_code` if `totp_secret` is enabled on the user) and generates a new `session_token`.

**Request Body:**
```json
{
  "username": "CharlieM312",
  "password": "your-password",
  "totp_code": "123456"
}
```

**Response (`200 OK`):**
```json
{
  "success": true,
  "token": "550e8400-e29b-41d4-a716-446655440000",
  "username": "CharlieM312"
}
```

### 2. `POST /api/logout`
Clears the active `session_token` in D1 for the Bearer token sent in the `Authorization` header.

### 3. `GET /api/2fa/status` *(Protected)*
Returns which 2FA methods and passkeys are currently active for the signed-in user:
```json
{
  "username": "CharlieM312",
  "totp_enabled": true,
  "webauthn_enabled": true,
  "passkey_count": 2,
  "passkeys": [
    {
      "id": 1,
      "credential_id": "base64url-id-1",
      "label": "Security Key #1",
      "created_at": "2026-11-15 22:30:00"
    }
  ]
}
```

### 4. `POST /api/2fa/totp/setup` & `POST /api/2fa/totp/verify` *(Protected)*
Two-step enrollment for Microsoft Authenticator / Yubico Authenticator so the user cannot be locked out before confirming their app generates valid codes:
1. **`POST /api/2fa/totp/setup`**: Generates a Base32 secret, stores it in `users.totp_pending_secret`, and returns `{ secret, otpauth_url, pending_verification: true }`.
2. **`POST /api/2fa/totp/verify`**: Accepts `{ "code": "123456" }` (or `{ "totp_code": "123456" }`), verifies it against `totp_pending_secret`, and promotes it to `users.totp_secret` (`{ "success": true, "totp_enabled": true }`).

### 5. `DELETE /api/2fa/totp`, `DELETE /api/webauthn`, & `DELETE /api/2fa` *(Protected)*
Remove/disable 2FA methods for the signed-in user:
- `DELETE /api/2fa/totp` (or `POST /api/2fa/totp/disable`): Clears `totp_secret` and `totp_pending_secret`.
- `DELETE /api/webauthn?credential_id=<id>` (or JSON body `{ "credential_id": "<id>" }`): Deletes a specific passkey from `user_passkeys`. Calling `DELETE /api/webauthn` without `credential_id` removes all registered passkeys for the user.
- `DELETE /api/2fa`: Disables both TOTP and WebAuthn (or pass `{ "type": "totp" | "webauthn" | "all" }`).

### 6. `POST /api/webauthn/register-options` & `POST /api/webauthn/register-verify` *(Protected)*
Enrolls a YubiKey / FIDO2 security key or passkey for the signed-in user (multiple passkeys per user supported):
- `POST /api/webauthn/register-options` returns `{ challenge, rpId, pubKeyCredParams, excludeCredentials }`.
- `POST /api/webauthn/register-verify` accepts `{ credential_id, public_key, client_data_json, authenticator_data?, label? }`, verifies `challenge`, `origin`, `type === "webauthn.create"`, and SPKI key validity, and adds it to `user_passkeys`, returning `{ success: true, passkey_count }`.

### 7. `POST /api/webauthn/login-options` & `POST /api/webauthn/login-verify` *(Public)*
Authenticates a user with their enrolled YubiKey / security key:
- `POST /api/webauthn/login-options` accepts `{ username, password? }` and returns `{ challenge, rpId, allowCredentials }`.
- `POST /api/webauthn/login-verify` verifies `clientDataJSON` (`challenge`, `origin`, `type === "webauthn.get"`), `authenticatorData` (`rpIdHash`, User Present `UP` flag, monotonic `sign_count`), and the ECDSA P-256 / RS256 signature using Web Crypto, then returns `{ success: true, token, username }`.

### 8. `GET /api/oauth/providers`, `POST /api/oauth/options`, & `POST /api/oauth/login` *(Public)*
Supports signing in with **GitHub, Google, Microsoft (Entra / Personal), and Apple** with automatic **Admin Approval** gating for new accounts:
1. **`GET /api/oauth/providers` (or `POST /api/oauth/options`)**: Issues a one-time CSRF `state` token in `oauth_states` and returns configured provider Client IDs (`GITHUB_CLIENT_ID`, `GOOGLE_CLIENT_ID`, `MICROSOFT_CLIENT_ID`, `APPLE_CLIENT_ID`).
2. **`POST /api/oauth/login`**:
   - Accepts `{ provider: "github" | "google" | "microsoft" | "apple", state, code?, redirect_uri?, id_token?, username?, totp_code? }`. Requires a valid one-time `state` nonce and either a server-exchanged authorization `code` or a cryptographically verified OIDC `id_token` (JWKS `RS256`/`ES256`, `iss`, `aud`, `exp`).
   - Exchanges authorization `code` values automatically for **GitHub** (`GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`), **Google** (`GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` via `https://oauth2.googleapis.com/token`), and **Microsoft** (`MICROSOFT_CLIENT_ID` / `MICROSOFT_CLIENT_SECRET` via `https://login.microsoftonline.com/common/oauth2/v2.0/token`).
   - **If already linked to an `'approved'` user**: Issues a `session_token` and returns `{ success: true, token, username, provider, role, is_admin, status: "approved" }`.
   - **If new user (or `'pending'` user)**: Creates the user with `status = 'pending'` in `users` and links their OAuth identity in `user_oauth_accounts`, returning `202 Accepted` (or `403` on subsequent attempts while still pending):
     ```json
     {
       "success": false,
       "pending_approval": true,
       "status": "pending",
       "username": "new_user",
       "provider": "github",
       "message": "Your OAuth account has been registered and is awaiting admin approval before you can sign in."
     }
     ```

### 9. `POST /api/oauth/link` & `DELETE /api/oauth/link` *(Protected)*
Links or unlinks a GitHub, Google, Microsoft, or Apple account to the currently signed-in user:
- `POST /api/oauth/link`: Accepts `{ provider, state, code?, redirect_uri?, id_token? }` (requires `account:write` scope or interactive session) and returns `{ success: true, oauth_accounts }`.
- `DELETE /api/oauth/link?provider=github` (or `?id=1`): Removes the linked OAuth account from the signed-in user.

### 10. `POST /api/register` *(Public)*
Submits a username/password account request (`{ username, password, email? }`) which creates a row in `users` with `status = 'pending'` awaiting admin approval.

### 11. `PATCH /api/user/username` (or `PATCH /api/user`) *(Protected)*
Renames the currently signed-in user's username across `users`, `airport_visits`, `user_passkeys`, and `user_oauth_accounts` in a single atomic D1 `db.batch()` transaction and purges the edge cache for both old and new usernames:
```json
{
  "new_username": "CharlieM"
}
```
**Response (`200 OK`):**
```json
{
  "success": true,
  "old_username": "CharlieM312",
  "username": "CharlieM"
}
```

### 12. `PATCH /api/user/password` (or `POST /api/user/password`) *(Protected)*
Changes or sets the signed-in user's password using Web Crypto `PBKDF2-SHA256` (`100,000` iterations + random 16-byte salt):
- If the user already has a password (`has_password: true` in `GET /api/2fa/status`), `current_password` is required and verified first.
- If the user was created via OAuth (`has_password: false`), they can set a password for the first time by passing `{ "new_password": "your-new-password" }`.
- Optional `"revoke_other_sessions": true` revokes all other active device sessions upon password change.

### 13. `GET /api/sessions` & `DELETE /api/sessions/:id` *(Protected)*
Multi-device session management (30-day session TTL):
- **`GET /api/sessions`**: Lists all active sessions for the signed-in user:
  ```json
  {
    "username": "CharlieM312",
    "sessions": [
      {
        "id": 1,
        "user_agent": "Mozilla/5.0 ...",
        "ip_address": "203.0.113.10",
        "created_at": "2026-11-18 20:55:00",
        "last_used_at": "2026-11-18 21:00:00",
        "expires_at": 1797627300000,
        "is_current": true
      }
    ]
  }
  ```
- **`DELETE /api/sessions/:id`** (or `DELETE /api/sessions?id=1`): Revokes a specific device session.
- **`DELETE /api/sessions?all_others=true`** (or `{ "all_others": true }`): Revokes all sessions except the current device.

### 14. `GET /api/api-keys`, `POST /api/api-keys`, & `DELETE /api/api-keys/:id` *(Protected)*
Personal Access Tokens (`atk_...`) for logging flights from iOS Shortcuts, scripts, or CLI tools:
- **`GET /api/api-keys`**: Lists all tokens (`id`, `label`, `key_prefix`, `scopes`, `created_at`, `last_used_at`, `expires_at`, `expired`).
- **`POST /api/api-keys`**: Accepts `{ "label": "iOS Shortcut", "expires_in_days": 365, "scopes": ["visits:write", "account:read"] }`, stores only the SHA-256 hash in `user_api_keys`, and returns the raw `api_key` (`atk_...`) once (`201 Created`). Default keys carry `visits:write` and `account:read` scopes (sensitive account/2FA/key mutations require interactive sessions or explicit `account:write`, and admin endpoints require `admin` scope).
- **`DELETE /api/api-keys/:id`** (or `DELETE /api/api-keys?id=1`): Revokes the specified API key.

### 15. `GET /api/admin/users`, `PATCH /api/admin/users/:username`, & `DELETE /api/admin/users/:username` *(Admin Only)*
Admin endpoints for approving, rejecting, renaming, or deleting user accounts:
- **`GET /api/admin/users`** (optional `?status=pending`): Returns `{ pending_count, total_count, users: [...] }` with each user's `status` (`'pending' | 'approved' | 'rejected'`), `role` (`'admin' | 'user'`), and linked `oauth_accounts`.
- **`PATCH /api/admin/users/:username`** (or `PATCH /api/admin/users` with `{ username, status?: "approved" | "rejected" | "pending", role?: "admin" | "user", new_username?: "..." }`): Approves or rejects a user account, updates their role, and/or renames their username across all tables.
- **`DELETE /api/admin/users/:username`**: Permanently deletes a pending/rejected user and cascades deletion to their `user_oauth_accounts` and `user_passkeys`.

---

## Public Read Endpoints

> **Privacy Note:** Unauthenticated requests receive `null` for `visit_date`, `last_visit_date`, and `first_visit_date` (and `[]` for `visits_by_year`), and paginate strictly by numeric visit `id` in `x-next-cursor`. Authenticated callers (sending `Authorization: Bearer <token>` or the `__Host-atk_session` cookie) receive full visit dates with `Cache-Control: private, no-store`.

### 3. `GET /api/visits`
Returns visits joined with the `airports` reference table for coordinates and location details (`visit_date` is `null` unless authenticated).

**Query Parameters:**
- `username` *(optional)*: Filter visits by username (uses composite index `idx_visits_user_date`).
- `limit` *(optional)*: Max records to return (default `100`, max `500`).
- `before` *(optional)*: Keyset cursor pagination (`<id>` for unauthenticated callers, or `YYYY-MM-DD:<id>` / `YYYY-MM-DD` for authenticated callers, returned in the `x-next-cursor` response header).

**Example Response (`200 OK`):**
```json
[
  {
    "id": 1,
    "iata_code": "HAM",
    "airport_name": "Hamburg Airport",
    "visit_date": "2026-09-15",
    "username": "CharlieM312",
    "notes": "First flight logged",
    "origin_iata": "LHR",
    "flight_number": "BA968",
    "distance_km": 745.0,
    "city": "Hamburg",
    "country": "Germany",
    "latitude": 53.6304,
    "longitude": 9.9882
  }
]
```

---

### 4. `GET /api/visits/airports`
Returns visited airport IATA codes (uses covering index `idx_visits_user_date`).

**Query Parameters:**
- `username` *(optional)*: Filter by username.
- `distinct` *(optional)*: Set `?distinct=true` to group by `iata_code` and include `visit_count` and `last_visit_date`.

---

### 5. `GET /api/stats`
Executes 5 analytical queries in a single D1 `db.batch()` round-trip to return travel statistics and total distance flown.

**Query Parameters:**
- `username` *(optional)*: Filter stats for a specific user (defaults to all users).

**Example Response (`200 OK`):**
```json
{
  "username": "CharlieM312",
  "total_visits": 1,
  "unique_airports": 1,
  "unique_countries": 1,
  "first_visit_date": "2026-09-15",
  "last_visit_date": "2026-09-15",
  "total_distance_km": 745.0,
  "total_distance_miles": 462.9,
  "most_visited_airports": [
    {
      "iata_code": "HAM",
      "airport_name": "Hamburg Airport",
      "city": "Hamburg",
      "country": "Germany",
      "visit_count": 1
    }
  ],
  "countries_visited": [
    {
      "country": "Germany",
      "visit_count": 1,
      "unique_airports": 1
    }
  ],
  "visits_by_year": [
    {
      "year": "2026",
      "visit_count": 1,
      "unique_airports": 1
    }
  ]
}
```

---

### 6. `GET /api/airports`
Look up, search, or find the nearest airports by GPS coordinates in the `airports` reference table.

**Query Parameters:**
- `code` *(optional)*: Exact 3-letter IATA code lookup (e.g., `?code=LHR`).
- `search` *(optional)*: Case-insensitive substring search across `iata_code`, `name`, `city`, and `country` (e.g., `?search=London`).
- `lat` & `lon` *(optional, or `latitude` & `longitude`)*: Returns the closest airports ranked by Haversine distance (`distance_from_location_km` & `distance_from_location_miles`). Supports optional `limit` (default `5`) and `max_km` radius filter.

---

## Protected Write Endpoints

### 7. `POST /api/visits`
Log a new airport visit. Validates the session token or `atk_...` API key in `Authorization: Bearer <token>`, sets `username` from the authenticated user, validates `iata_code` (or **auto-detects the nearest airport within 35 km** when `latitude` and `longitude` are passed instead of `iata_code`), defaults `visit_date` to today (`YYYY-MM-DD`) when using GPS coordinates, auto-populates `airport_name` if omitted, and auto-computes Haversine `distance_km`.

**Request Body:**
```json
{
  "iata_code": "HAM",
  "origin_iata": "LHR",
  "visit_date": "2026-09-15",
  "flight_number": "BA968",
  "notes": "First flight logged"
}
```

**Response (`200 OK`):**
```json
{
  "success": true,
  "id": 1,
  "username": "CharlieM312",
  "airport_name": "Hamburg Airport",
  "distance_km": 745.0,
  "changes": 1
}
```

---

### 8. `POST /api/visits/batch`
Bulk-insert multiple visits in a single D1 `db.batch()` call. Automatically associates visits with the authenticated user, validates IATA codes against `airports`, resolves `airport_name`, and calculates `distance_km`.

---

### 9. `PATCH /api/visits/:id` *(or `PATCH /api/visits`)*
Edit an existing visit by ID (passed in the URL path `/api/visits/1` or in the JSON body `{"id": 1, ...}`). Restricted to the visit's owner or an administrator. Only fields included in the body are updated, and `distance_km` is automatically recalculated if `iata_code` or `origin_iata` changes.

---

### 10. `DELETE /api/visits/:id` *(or `DELETE /api/visits`)*
Delete a visit by ID (passed in the URL path `/api/visits/1` or in the JSON body `{"id": 1}`). Restricted to the visit's owner or an administrator.

---

### 11. `POST /api/airports` *(Admin Only)*
Add or upsert a single airport object or an array of airports (`{ "airports": [...] }`, up to 100 per batch) into the `airports` reference table using `db.batch()`.
