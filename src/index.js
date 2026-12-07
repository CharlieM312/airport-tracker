/**
 * Airport Tracker Worker API
 *
 * Authentication, 2FA, WebAuthn, OAuth & Admin Approval Endpoints:
 * - POST   /api/login                     (Validates username, PBKDF2/plaintext password, brute-force lockout, approval status, and optional TOTP)
 * - POST   /api/register                  (Creates a 'pending' account request with PBKDF2-hashed password awaiting admin approval)
 * - POST   /api/logout                    (Revokes the active session token in `user_sessions` and `users`)
 * - PATCH  /api/user/username             (Protected: renames the signed-in user across all tables)
 * - PATCH  /api/user/password             (Protected: changes or sets the signed-in user's password using PBKDF2-SHA256)
 * - GET    /api/sessions                  (Protected: lists active multi-device sessions for the signed-in user)
 * - DELETE /api/sessions                  (Protected: revokes a specific session by id or all other sessions)
 * - GET    /api/api-keys                  (Protected: lists personal access tokens / API keys for the signed-in user)
 * - POST   /api/api-keys                  (Protected: generates a new `atk_...` personal access token)
 * - DELETE /api/api-keys                  (Protected: revokes a personal access token by id)
 * - GET    /api/oauth/providers           (Public: lists supported OAuth providers [github, google, microsoft, apple] & client IDs)
 * - POST   /api/oauth/options             (Public: generates CSRF state nonce & returns provider config)
 * - POST   /api/oauth/login               (Public: signs in an approved OAuth user or creates a 'pending' account for admin approval)
 * - POST   /api/oauth/link                (Protected: links a GitHub/Google/Microsoft/Apple identity to the signed-in user)
 * - DELETE /api/oauth/link                (Protected: unlinks an OAuth provider from the signed-in user)
 * - GET    /api/admin/users               (Admin: lists users & pending approval requests)
 * - PATCH  /api/admin/users               (Admin: approves/rejects a user, updates their role, or renames their username)
 * - DELETE /api/admin/users               (Admin: deletes a pending/rejected user account)
 * - GET    /api/2fa/status                (Protected: returns { totp_enabled, webauthn_enabled, passkeys, oauth_accounts, role, status })
 * - POST   /api/2fa/totp/setup            (Protected: generates pending Base32 TOTP secret & otpauth:// URI)
 * - POST   /api/2fa/totp/verify           (Protected: verifies a 6-digit code and activates totp_secret)
 * - DELETE /api/2fa/totp                  (Protected: disables Authenticator TOTP 2FA)
 * - DELETE /api/webauthn                  (Protected: removes registered YubiKey / security key)
 * - DELETE /api/2fa                       (Protected: disables TOTP, WebAuthn, or both)
 * - POST   /api/webauthn/register-options (Protected: generates challenge to enroll a YubiKey / Passkey)
 * - POST   /api/webauthn/register-verify  (Protected: saves YubiKey credential_id & SPKI public_key)
 * - POST   /api/webauthn/login-options    (Public: generates challenge & allowCredentials for YubiKey sign-in)
 * - POST   /api/webauthn/login-verify     (Public: verifies YubiKey ECDSA/RSA signature & issues session token)
 *
 * Public Read Endpoints:
 * - GET /api/visits          (?username=&limit=&before=)
 * - GET /api/visits/airports (?username=&distinct=true)
 * - GET /api/stats           (?username=)
 * - GET /api/airports        (?code=LHR or ?search=London)
 *
 * Protected Write Endpoints (Authorization: Bearer <session_token>):
 * - POST   /api/visits       (Single visit insert; uses authenticated user's username)
 * - POST   /api/visits/batch (Bulk insert visits using D1 db.batch())
 * - PATCH  /api/visits       (or PATCH /api/visits/:id — update an existing visit)
 * - DELETE /api/visits       (or DELETE /api/visits/:id — delete a visit)
 * - POST   /api/airports     (Single or batch upsert into the airports reference table)
 */

const EARTH_RADIUS_KM = 6371;
const KM_TO_MILES = 0.621371;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const PBKDF2_ITERATIONS = 100000;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes
const LAST_USED_UPDATE_INTERVAL_MS = 5 * 60 * 1000; // Throttle last_used_at writes to 5 minutes
const OAUTH_STATE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const MAX_BATCH_SIZE = 100;
const MAX_NOTES_LENGTH = 2000;
const MAX_NAME_LENGTH = 200;
const MAX_LABEL_LENGTH = 100;
const MAX_PASSWORD_LENGTH = 256;
const MAX_FLIGHT_NUMBER_LENGTH = 16;

const VALID_API_KEY_SCOPES = ["visits:write", "account:read", "account:write", "admin"];
const DEFAULT_API_KEY_SCOPES = ["visits:write", "account:read"];

const DEFAULT_ALLOWED_ORIGINS = [
  "https://charlie-meader.com",
  "https://www.charlie-meader.com",
];

const RESTRICTED_BASE_HEADERS = {
  "Access-Control-Allow-Methods": "GET, POST, PATCH, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, x-d1-bookmark",
  "Access-Control-Expose-Headers": "x-d1-bookmark, x-next-cursor",
  "X-Content-Type-Options": "nosniff",
};

const PUBLIC_CORS_HEADERS = {
  ...RESTRICTED_BASE_HEADERS,
  "Access-Control-Allow-Origin": "*",
};

function isPublicReadRoute(method, pathname) {
  const upperMethod = String(method || "").toUpperCase();
  if (upperMethod !== "GET" && upperMethod !== "HEAD") {
    return false;
  }
  return (
    pathname === "/" ||
    pathname === "" ||
    pathname === "/api" ||
    pathname === "/api/" ||
    pathname === "/api/health" ||
    pathname === "/api/visits" ||
    pathname === "/api/visits/airports" ||
    pathname === "/api/stats" ||
    pathname === "/api/airports" ||
    pathname === "/api/flights" ||
    pathname.startsWith("/api/flights/")
  );
}

function isAllowedBrowserOrigin(originHeader, requestUrl, env) {
  if (!originHeader) return false;
  let parsedOrigin;
  try {
    parsedOrigin = new URL(String(originHeader).trim());
  } catch {
    return false;
  }

  if (parsedOrigin.protocol !== "https:" && parsedOrigin.protocol !== "http:") {
    return false;
  }

  // Allow same-origin requests
  if (requestUrl && parsedOrigin.origin === requestUrl.origin) {
    return true;
  }

  // Allow localhost / loopback development origins on any port
  const host = parsedOrigin.hostname.toLowerCase();
  if (host === "localhost" || host === "127.0.0.1" || host === "[::1]") {
    return true;
  }

  const configuredList = env && env.ALLOWED_ORIGINS
    ? String(env.ALLOWED_ORIGINS)
        .split(",")
        .map((o) => o.trim().replace(/\/+$/, "").toLowerCase())
        .filter(Boolean)
    : [];
  const allowedSet = new Set([
    ...DEFAULT_ALLOWED_ORIGINS.map((o) => o.toLowerCase()),
    ...configuredList,
  ]);

  return allowedSet.has(parsedOrigin.origin.toLowerCase());
}

function attachCorsOriginHeaders(response, allowOriginValue) {
  if (!allowOriginValue) {
    return response;
  }
  if (
    response.headers.get("Access-Control-Allow-Origin") === allowOriginValue &&
    (allowOriginValue === "*" || response.headers.get("Vary") === "Origin")
  ) {
    return response;
  }
  const headers = new Headers(response.headers);
  headers.set("Access-Control-Allow-Origin", allowOriginValue);
  if (allowOriginValue !== "*") {
    headers.set("Vary", "Origin");
  }
  if (!headers.has("X-Content-Type-Options")) {
    headers.set("X-Content-Type-Options", "nosniff");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

class ClientHttpError extends Error {
  constructor(status, publicMessage) {
    super(publicMessage);
    this.name = "ClientHttpError";
    this.status = status;
    this.publicMessage = publicMessage;
  }
}

function jsonResponse(data, init = {}, db = null) {
  const bookmark =
    db && typeof db.getBookmark === "function" ? db.getBookmark() : null;
  const headers = {
    ...RESTRICTED_BASE_HEADERS,
    "Cache-Control": "no-store",
    ...(bookmark ? { "x-d1-bookmark": bookmark } : {}),
    ...(init.headers || {}),
  };
  if (data && typeof data === "object" && !Array.isArray(data)) {
    if (data.error && !data.message) {
      data = { ...data, message: data.error };
    }
  }
  return Response.json(data, { ...init, headers });
}

function serverErrorResponse(err, contextLabel, db = null) {
  if (err instanceof ClientHttpError) {
    return jsonResponse(
      { error: err.publicMessage },
      { status: err.status || 400 },
      db
    );
  }
  console.error(`[${contextLabel}]`, err);
  return jsonResponse({ error: "Internal server error" }, { status: 500 }, db);
}

async function parseJsonBody(request, db, { optional = false, allowArray = false } = {}) {
  let rawText = "";
  try {
    rawText = await request.text();
  } catch {
    return {
      data: null,
      errorResponse: jsonResponse(
        { error: "Invalid or unreadable request body" },
        { status: 400 },
        db
      ),
    };
  }

  if (!rawText || !rawText.trim()) {
    if (optional) {
      return { data: {}, errorResponse: null };
    }
    return {
      data: null,
      errorResponse: jsonResponse(
        { error: "JSON request body is required" },
        { status: 400 },
        db
      ),
    };
  }

  try {
    const parsed = JSON.parse(rawText);
    if (
      parsed == null ||
      typeof parsed !== "object" ||
      (!allowArray && Array.isArray(parsed))
    ) {
      return {
        data: null,
        errorResponse: jsonResponse(
          { error: "JSON request body must be an object" },
          { status: 400 },
          db
        ),
      };
    }
    return { data: parsed, errorResponse: null };
  } catch {
    return {
      data: null,
      errorResponse: jsonResponse(
        { error: "Malformed JSON in request body" },
        { status: 400 },
        db
      ),
    };
  }
}

async function fetchWithTimeout(resource, options = {}, timeoutMs = 4000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(resource, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function enforceRateLimit(request, limiterBinding, prefix, db = null) {
  if (!limiterBinding || typeof limiterBinding.limit !== "function") {
    return null;
  }
  const clientIp =
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For") ||
    "anonymous";
  try {
    const { success } = await limiterBinding.limit({
      key: `${prefix}:${clientIp}`,
    });
    if (!success) {
      return jsonResponse(
        { error: "Too many requests. Please wait a moment and try again." },
        { status: 429 },
        db
      );
    }
  } catch {
    // Fail open if rate limit binding encounters a local preview error
  }
  return null;
}

function isValidIsoDate(dateStr) {
  const str = String(dateStr || "").trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(str)) return false;
  const parsed = new Date(`${str}T00:00:00.000Z`);
  if (Number.isNaN(parsed.getTime())) return false;
  return parsed.toISOString().slice(0, 10) === str;
}

function isValidCoordinatePair(lat, lon) {
  const numLat = Number(lat);
  const numLon = Number(lon);
  return (
    Number.isFinite(numLat) &&
    Number.isFinite(numLon) &&
    numLat >= -90 &&
    numLat <= 90 &&
    numLon >= -180 &&
    numLon <= 180
  );
}

function isValidIataCode(code) {
  return /^[A-Z0-9]{3,4}$/.test(String(code || "").trim().toUpperCase());
}

function isValidUsernameFormat(username) {
  return /^[a-zA-Z0-9_.-]{2,32}$/.test(String(username || "").trim());
}

function isValidEmailFormat(email) {
  const str = String(email || "").trim();
  return str.length > 0 && str.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(str);
}

function parseSqliteTimestampMs(value) {
  if (!value) return null;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  const str = String(value).trim();
  if (!str) return null;
  const normalized = str.includes("T") ? str : `${str.replace(" ", "T")}Z`;
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? ms : null;
}

// ============================================================================
// TOTP & WebAuthn Cryptographic Helpers (Web Crypto API)
// ============================================================================

function generateBase32Secret(byteLength = 20) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32ToBytes(base32) {
  const cleaned = String(base32 || "")
    .toUpperCase()
    .replace(/=+$/, "")
    .replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(bytes);
}

async function generateTotpCode(secretBase32, counter) {
  const keyBytes = base32ToBytes(secretBase32);
  const counterBytes = new ArrayBuffer(8);
  const view = new DataView(counterBytes);
  view.setUint32(4, counter, false);

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, counterBytes));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

async function verifyTotp(secretBase32, code) {
  const cleanCode = String(code || "").trim();
  if (!/^\d{6}$/.test(cleanCode)) return false;
  const currentStep = Math.floor(Date.now() / 30000);
  // Allow +/- 1 time step (30s window) for clock drift
  for (const offset of [-1, 0, 1]) {
    if ((await generateTotpCode(secretBase32, currentStep + offset)) === cleanCode) {
      return true;
    }
  }
  return false;
}

function base64UrlToBytes(base64Url) {
  const str = String(base64Url || "");
  const padding = "=".repeat((4 - (str.length % 4)) % 4);
  const base64 = (str + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Compute SHA-256 hex digest using Web Crypto (used for hashing API keys).
 */
async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(String(input || ""));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Check whether a stored password value is already in PBKDF2 format (`pbkdf2$<iterations>$<salt>$<hash>`).
 */
function isHashedPassword(stored) {
  return typeof stored === "string" && stored.startsWith("pbkdf2$");
}

/**
 * Hash a plaintext password using Web Crypto PBKDF2-SHA256.
 */
async function hashPassword(plainPassword, saltBytes = null, iterations = PBKDF2_ITERATIONS) {
  const salt = saltBytes || crypto.getRandomValues(new Uint8Array(16));
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(plainPassword)),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    256
  );
  return `pbkdf2$${iterations}$${bytesToBase64Url(salt)}$${bytesToBase64Url(
    new Uint8Array(derivedBits)
  )}`;
}

/**
 * Verify a user's password against either a PBKDF2 hash or a legacy plaintext password.
 * Automatically upgrades legacy plaintext passwords in D1 to PBKDF2-SHA256 upon successful verification.
 */
async function verifyUserPassword(db, user, inputPassword) {
  if (!user || !user.password || !inputPassword) {
    return false;
  }

  const stored = String(user.password);
  if (isHashedPassword(stored)) {
    const parts = stored.split("$");
    if (parts.length !== 4) return false;
    const iterations = parseInt(parts[1], 10) || PBKDF2_ITERATIONS;
    const salt = base64UrlToBytes(parts[2]);
    const expectedHash = await hashPassword(inputPassword, salt, iterations);
    if (expectedHash.length !== stored.length) return false;
    let diff = 0;
    for (let i = 0; i < stored.length; i++) {
      diff |= stored.charCodeAt(i) ^ expectedHash.charCodeAt(i);
    }
    return diff === 0;
  }

  // Legacy plaintext comparison + automatic upgrade to PBKDF2-SHA256
  if (stored === String(inputPassword)) {
    try {
      const upgradedHash = await hashPassword(inputPassword);
      await db
        .prepare("UPDATE users SET password = ? WHERE username = ?")
        .bind(upgradedHash, user.username)
        .run();
    } catch {
      // Non-fatal if upgrade write fails
    }
    return true;
  }

  return false;
}

/**
 * Convert WebAuthn ASN.1 DER ECDSA signature into 64-byte IEEE P1363 (r || s) format for Web Crypto.
 */
function derToP1363Signature(derBytes) {
  let offset = 2;
  if (derBytes[1] & 0x80) {
    offset += derBytes[1] & 0x7f;
  }
  const rLen = derBytes[offset + 1];
  let r = derBytes.slice(offset + 2, offset + 2 + rLen);
  offset += 2 + rLen;
  const sLen = derBytes[offset + 1];
  let s = derBytes.slice(offset + 2, offset + 2 + sLen);

  if (r.length > 32) r = r.slice(r.length - 32);
  if (s.length > 32) s = s.slice(s.length - 32);

  const raw = new Uint8Array(64);
  raw.set(r, 32 - r.length);
  raw.set(s, 64 - s.length);
  return raw;
}

/**
 * Determine the Relying Party ID (rpId) from the browser Origin header (fallback to request URL hostname).
 */
function getRpId(request, url) {
  const origin = request.headers.get("Origin");
  if (origin) {
    try {
      return new URL(origin).hostname;
    } catch {
      // Fallback to url.hostname
    }
  }
  return url.hostname;
}

/**
 * Return all registered passkeys for a username.
 */
async function getUserPasskeys(db, username) {
  const { results } = await db
    .prepare(
      "SELECT id, credential_id, public_key, label, sign_count, created_at FROM user_passkeys WHERE username = ? ORDER BY id ASC"
    )
    .bind(username)
    .all();
  return results || [];
}

/**
 * Validate WebAuthn clientData.origin against the expected Relying Party ID (rpId).
 */
function isValidWebAuthnOrigin(originStr, expectedRpId) {
  if (!originStr || !expectedRpId) return false;
  try {
    const parsedOrigin = new URL(String(originStr));
    const isLocalOrTest =
      parsedOrigin.hostname === "localhost" ||
      parsedOrigin.hostname === "127.0.0.1" ||
      parsedOrigin.hostname === "example.com";
    if (parsedOrigin.protocol !== "https:" && !isLocalOrTest) {
      return false;
    }
    return parsedOrigin.hostname.toLowerCase() === String(expectedRpId).toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Validate SPKI public_key bytes can be imported as ECDSA P-256 (ES256) or RSA (RS256).
 */
async function validateWebAuthnPublicKey(publicKeyBase64Url) {
  let spkiBytes;
  try {
    spkiBytes = base64UrlToBytes(publicKeyBase64Url);
  } catch {
    return false;
  }
  if (!spkiBytes || spkiBytes.length < 32) return false;
  try {
    await crypto.subtle.importKey(
      "spki",
      spkiBytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    return true;
  } catch {
    try {
      await crypto.subtle.importKey(
        "spki",
        spkiBytes,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
      );
      return true;
    } catch {
      return false;
    }
  }
}

/**
 * Verify authenticatorData rpIdHash (SHA-256(rpId)), User Present (UP) flag, and extract signCount.
 */
async function verifyAuthenticatorData(authDataBytes, expectedRpId) {
  if (!authDataBytes || authDataBytes.length < 37) {
    return { ok: false, error: "Invalid authenticatorData length" };
  }
  const expectedRpIdHash = new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(String(expectedRpId))
    )
  );
  let hashDiff = 0;
  for (let i = 0; i < 32; i++) {
    hashDiff |= authDataBytes[i] ^ expectedRpIdHash[i];
  }
  if (hashDiff !== 0) {
    return { ok: false, error: "WebAuthn rpIdHash mismatch" };
  }
  const flags = authDataBytes[32];
  const userPresent = (flags & 0x01) !== 0;
  if (!userPresent) {
    return { ok: false, error: "WebAuthn User Present (UP) flag not set" };
  }
  const view = new DataView(
    authDataBytes.buffer,
    authDataBytes.byteOffset,
    authDataBytes.byteLength
  );
  const signCount = view.getUint32(33, false);
  return { ok: true, signCount };
}

const SUPPORTED_OAUTH_PROVIDERS = ["github", "google", "microsoft"];

const OIDC_JWKS_ENDPOINTS = {
  google: "https://www.googleapis.com/oauth2/v3/certs",
  microsoft: "https://login.microsoftonline.com/common/discovery/v2.0/keys"
};

const JWKS_CACHE = new Map();
const JWKS_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour
const MAX_JWKS_CACHE_ENTRIES = 8;

/**
 * Check if a user account is currently locked due to brute-force login attempts.
 */
function checkAccountLockout(user, db = null) {
  if (!user || !user.locked_until) return null;
  const lockedUntilMs = Number(user.locked_until);
  const nowMs = Date.now();
  if (Number.isFinite(lockedUntilMs) && lockedUntilMs > nowMs) {
    const retryAfterSeconds = Math.max(1, Math.ceil((lockedUntilMs - nowMs) / 1000));
    const minutes = Math.ceil(retryAfterSeconds / 60);
    return jsonResponse(
      {
        error: `Too many failed login attempts. Account is locked for ${minutes} minute(s).`,
        locked: true,
        retry_after_seconds: retryAfterSeconds,
      },
      { status: 429 },
      db
    );
  }
  return null;
}

/**
 * Increment failed login attempts and lock the account for 15 minutes after 5 consecutive failures.
 */
async function recordFailedLoginAttempt(db, user) {
  if (!user || !user.username) return null;
  const nowMs = Date.now();
  // If a previous lockout already expired, restart counter at 1
  const wasExpiredLock =
    user.locked_until && Number(user.locked_until) <= nowMs;
  const baseAttempts = wasExpiredLock
    ? 0
    : Number(user.failed_login_attempts || 0);
  const nextAttempts = baseAttempts + 1;
  const lockedUntil =
    nextAttempts >= MAX_FAILED_LOGIN_ATTEMPTS
      ? nowMs + LOCKOUT_DURATION_MS
      : null;

  await db
    .prepare(
      "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE username = ?"
    )
    .bind(nextAttempts, lockedUntil, user.username)
    .run();

  return {
    attempts: nextAttempts,
    locked: Boolean(lockedUntil),
    locked_until: lockedUntil,
    remaining_attempts: Math.max(0, MAX_FAILED_LOGIN_ATTEMPTS - nextAttempts),
  };
}

/**
 * Reset failed login counter and clear any lockout after a successful sign-in.
 */
async function clearFailedLoginAttempts(db, username) {
  try {
    await db
      .prepare(
        "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE username = ?"
      )
      .bind(username)
      .run();
  } catch {
    // Non-fatal
  }
}

/**
 * Create a new multi-device session row in `user_sessions` (and update `users.session_token` for compatibility)
 * in a single atomic D1 `db.batch()` round-trip.
 */
async function createUserSession(db, request, username) {
  const sessionToken = crypto.randomUUID();
  const nowMs = Date.now();
  const expiresAt = nowMs + SESSION_TTL_MS;
  const userAgent =
    (request.headers.get("User-Agent") || "Browser").slice(0, 255);
  const ipAddress =
    request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For") ||
    null;

  await db.batch([
    db.prepare("DELETE FROM user_sessions WHERE expires_at < ?").bind(nowMs),
    db
      .prepare(
        `INSERT INTO user_sessions (username, token, user_agent, ip_address, expires_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .bind(username, sessionToken, userAgent, ipAddress, expiresAt),
    db
      .prepare("UPDATE users SET session_token = ? WHERE username = ?")
      .bind(sessionToken, username),
  ]);

  return { token: sessionToken, expires_at: expiresAt };
}

/**
 * Return all linked OAuth accounts for a username.
 */
async function getUserOAuthAccounts(db, username) {
  const { results } = await db
    .prepare(
      "SELECT id, provider, provider_user_id, email, display_name, created_at FROM user_oauth_accounts WHERE username = ? ORDER BY id ASC"
    )
    .bind(username)
    .all();
  return results || [];
}

/**
 * Determine whether a user row has administrator privileges.
 */
function isUserAdmin(user) {
  if (!user) return false;
  if (user.isApiSecret) return true;
  if (user.role === "admin") return true;
  if (user.username === "CharlieM312" || Number(user.id) === 1) return true;
  return false;
}

/**
 * Fetch and cache JWKS public keys for an OIDC provider (Google, Microsoft, Apple).
 */
async function getProviderJwks(provider, env, forceRefresh = false) {
  if (env && env.OIDC_TEST_JWKS) {
    const parsed =
      typeof env.OIDC_TEST_JWKS === "string"
        ? JSON.parse(env.OIDC_TEST_JWKS)
        : env.OIDC_TEST_JWKS;
    return Array.isArray(parsed?.keys) ? parsed.keys : [];
  }

  const jwksUrl = OIDC_JWKS_ENDPOINTS[provider];
  if (!jwksUrl) {
    throw new ClientHttpError(
      400,
      `OIDC id_token verification is not supported for provider '${provider}'`
    );
  }

  const nowMs = Date.now();
  if (!forceRefresh) {
    const cached = JWKS_CACHE.get(provider);
    if (cached && cached.expiresAt > nowMs) {
      return cached.keys;
    }
  }

  const res = await fetchWithTimeout(
    jwksUrl,
    { headers: { Accept: "application/json" } },
    5000
  );
  if (!res.ok) {
    throw new ClientHttpError(
      401,
      `Unable to retrieve ${provider} OIDC signing keys`
    );
  }
  const body = await res.json();
  const keys = Array.isArray(body?.keys) ? body.keys : [];

  if (JWKS_CACHE.size >= MAX_JWKS_CACHE_ENTRIES) {
    const oldestKey = JWKS_CACHE.keys().next().value;
    JWKS_CACHE.delete(oldestKey);
  }
  JWKS_CACHE.set(provider, {
    keys,
    expiresAt: nowMs + JWKS_CACHE_TTL_MS,
  });
  return keys;
}

/**
 * Verify a JWS signature against a candidate JWK using Web Crypto (`RS256` or `ES256`).
 */
async function verifyJwtSignatureWithJwk(alg, jwk, signingInputBytes, sigBytes) {
  if (alg === "RS256" && jwk.kty === "RSA" && jwk.n && jwk.e) {
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    return crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      cryptoKey,
      sigBytes,
      signingInputBytes
    );
  }

  if (alg === "ES256" && jwk.kty === "EC" && jwk.x && jwk.y) {
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: jwk.crv || "P-256", x: jwk.x, y: jwk.y },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      cryptoKey,
      sigBytes,
      signingInputBytes
    );
  }

  return false;
}

/**
 * Cryptographically verify and validate an OpenID Connect JWT `id_token` (Google, Microsoft, Apple).
 */
async function verifyAndDecodeIdToken(idToken, provider, env) {
  const parts = String(idToken || "").trim().split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new ClientHttpError(400, "Invalid OIDC id_token format");
  }

  let header;
  let claims;
  let sigBytes;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(base64UrlToBytes(parts[1])));
    sigBytes = base64UrlToBytes(parts[2]);
  } catch {
    throw new ClientHttpError(400, "Invalid OIDC id_token encoding");
  }

  const alg = String(header?.alg || "");
  if (alg !== "RS256" && alg !== "ES256") {
    throw new ClientHttpError(401, "Unsupported OIDC id_token signing algorithm");
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
    throw new ClientHttpError(401, "OIDC id_token is missing expiration (exp)");
  }
  if (claims.exp < nowSeconds - 60) {
    throw new ClientHttpError(401, "OAuth id_token has expired");
  }
  if (claims.nbf != null && Number(claims.nbf) > nowSeconds + 60) {
    throw new ClientHttpError(401, "OAuth id_token is not yet valid");
  }

  const iss = String(claims.iss || "").trim();
  if (!iss) {
    throw new ClientHttpError(401, "OIDC id_token is missing issuer (iss)");
  }

  if (provider === "google") {
    if (iss !== "https://accounts.google.com" && iss !== "accounts.google.com") {
      throw new ClientHttpError(401, "Invalid Google id_token issuer");
    }
  } else if (provider === "microsoft") {
    const validMsIssuer =
      /^https:\/\/(login\.microsoftonline\.com|sts\.windows\.net)\/[a-z0-9-]+\/(v2\.0)?$/i.test(
        iss
      ) || iss === "https://login.live.com";
    if (!validMsIssuer) {
      throw new ClientHttpError(401, "Invalid Microsoft id_token issuer");
    }
  } else if (provider === "apple") {
    if (iss !== "https://appleid.apple.com") {
      throw new ClientHttpError(401, "Invalid Apple id_token issuer");
    }
  } else {
    throw new ClientHttpError(
      400,
      `OIDC id_token sign-in is not supported for provider '${provider}'`
    );
  }

  const expectedClientId =
    provider === "google"
      ? env.GOOGLE_CLIENT_ID
      : provider === "microsoft"
      ? env.MICROSOFT_CLIENT_ID
      : provider === "apple"
      ? env.APPLE_CLIENT_ID
      : null;

  if (expectedClientId) {
    const audList = Array.isArray(claims.aud)
      ? claims.aud
      : claims.aud
      ? [claims.aud]
      : [];
    if (!audList.includes(expectedClientId)) {
      throw new ClientHttpError(
        401,
        `OAuth id_token audience does not match configured ${provider} client ID`
      );
    }
  }

  const signingInputBytes = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  let jwks = await getProviderJwks(provider, env, false);
  let candidates = header.kid
    ? jwks.filter((k) => k.kid === header.kid)
    : jwks;

  if (candidates.length === 0 && header.kid && !(env && env.OIDC_TEST_JWKS)) {
    jwks = await getProviderJwks(provider, env, true);
    candidates = jwks.filter((k) => k.kid === header.kid);
  }

  let signatureVerified = false;
  for (const jwk of candidates) {
    try {
      if (await verifyJwtSignatureWithJwk(alg, jwk, signingInputBytes, sigBytes)) {
        signatureVerified = true;
        break;
      }
    } catch {
      // Try next matching JWK
    }
  }

  if (!signatureVerified) {
    throw new ClientHttpError(401, "Invalid OIDC id_token cryptographic signature");
  }

  const sub = String(claims.sub || claims.oid || "").trim();
  if (!sub) {
    throw new ClientHttpError(401, "OIDC id_token is missing subject (sub)");
  }

  return {
    provider_user_id: sub,
    email: claims.email || claims.preferred_username || null,
    display_name: claims.name || claims.preferred_username || claims.email || null,
  };
}

/**
 * Exchange a GitHub OAuth authorization `code` for an access token and fetch the GitHub user profile.
 */
async function exchangeGitHubCode(code, redirectUri, env) {
  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
    throw new ClientHttpError(
      503,
      "GitHub OAuth is not configured on this server"
    );
  }

  const tokenPayload = {
    client_id: env.GITHUB_CLIENT_ID,
    client_secret: env.GITHUB_CLIENT_SECRET,
    code: String(code).trim(),
  };
  if (redirectUri) {
    tokenPayload.redirect_uri = redirectUri;
  }

  const tokenRes = await fetchWithTimeout(
    "https://github.com/login/oauth/access_token",
    {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "User-Agent": "Airport-Tracker-Worker",
      },
      body: JSON.stringify(tokenPayload),
    },
    5000
  );

  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || !tokenData.access_token) {
    throw new ClientHttpError(
      401,
      tokenData.error_description ||
        tokenData.error ||
        "Failed to exchange GitHub OAuth code for access token"
    );
  }

  const userRes = await fetchWithTimeout(
    "https://api.github.com/user",
    {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "Airport-Tracker-Worker",
      },
    },
    5000
  );

  const ghUser = await userRes.json();
  if (!userRes.ok || !ghUser || !ghUser.id) {
    throw new ClientHttpError(401, "Failed to fetch GitHub user profile");
  }

  let primaryEmail = ghUser.email || null;
  if (!primaryEmail) {
    try {
      const emailsRes = await fetchWithTimeout(
        "https://api.github.com/user/emails",
        {
          headers: {
            Authorization: `Bearer ${tokenData.access_token}`,
            Accept: "application/vnd.github+json",
            "User-Agent": "Airport-Tracker-Worker",
          },
        },
        4000
      );
      if (emailsRes.ok) {
        const emails = await emailsRes.json();
        if (Array.isArray(emails)) {
          const found =
            emails.find((e) => e.primary && e.verified) ||
            emails.find((e) => e.verified);
          if (found && found.email) {
            primaryEmail = found.email;
          }
        }
      }
    } catch {
      // Optional email lookup fallback
    }
  }

  return {
    provider_user_id: String(ghUser.id),
    email: primaryEmail,
    display_name: ghUser.login || ghUser.name || null,
    username: ghUser.login || null,
  };
}

/**
 * Exchange a Microsoft (Entra / Personal) OAuth authorization `code` for an `id_token` / profile.
 */
async function exchangeMicrosoftCode(code, redirectUri, env) {
  if (!env.MICROSOFT_CLIENT_ID || !env.MICROSOFT_CLIENT_SECRET) {
    throw new ClientHttpError(
      503,
      "Microsoft OAuth is not configured on this server"
    );
  }

  const form = new URLSearchParams({
    client_id: env.MICROSOFT_CLIENT_ID,
    client_secret: env.MICROSOFT_CLIENT_SECRET,
    code: String(code).trim(),
    grant_type: "authorization_code",
    scope: "openid profile email User.Read",
  });
  if (redirectUri) {
    form.set("redirect_uri", redirectUri);
  }

  const tokenRes = await fetchWithTimeout(
    "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    },
    5000
  );

  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || (!tokenData.id_token && !tokenData.access_token)) {
    throw new ClientHttpError(
      401,
      tokenData.error_description ||
        tokenData.error ||
        "Failed to exchange Microsoft OAuth code"
    );
  }

  if (tokenData.id_token) {
    return verifyAndDecodeIdToken(tokenData.id_token, "microsoft", env);
  }

  const graphRes = await fetchWithTimeout(
    "https://graph.microsoft.com/v1.0/me",
    {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
      },
    },
    5000
  );
  const msUser = await graphRes.json();
  if (!graphRes.ok || !msUser || !msUser.id) {
    throw new ClientHttpError(401, "Failed to fetch Microsoft user profile");
  }

  return {
    provider_user_id: String(msUser.id),
    email: msUser.mail || msUser.userPrincipalName || null,
    display_name: msUser.displayName || msUser.userPrincipalName || null,
  };
}

/**
 * Exchange a Google OAuth 2.0 authorization `code` for an `id_token` / user profile.
 */
async function exchangeGoogleCode(code, redirectUri, env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    throw new ClientHttpError(
      503,
      "Google OAuth is not configured on this server"
    );
  }

  const form = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    client_secret: env.GOOGLE_CLIENT_SECRET,
    code: String(code).trim(),
    grant_type: "authorization_code",
  });
  if (redirectUri) {
    form.set("redirect_uri", redirectUri);
  }

  const tokenRes = await fetchWithTimeout(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    },
    5000
  );

  const tokenData = await tokenRes.json();
  if (!tokenRes.ok || (!tokenData.id_token && !tokenData.access_token)) {
    throw new ClientHttpError(
      401,
      tokenData.error_description ||
        tokenData.error ||
        "Failed to exchange Google OAuth code for token"
    );
  }

  if (tokenData.id_token) {
    return verifyAndDecodeIdToken(tokenData.id_token, "google", env);
  }

  const userRes = await fetchWithTimeout(
    "https://openidconnect.googleapis.com/v1/userinfo",
    {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
      },
    },
    5000
  );
  const gUser = await userRes.json();
  if (!userRes.ok || !gUser || !gUser.sub) {
    throw new ClientHttpError(401, "Failed to fetch Google user profile");
  }

  return {
    provider_user_id: String(gUser.sub),
    email: gUser.email || null,
    display_name: gUser.name || gUser.email || null,
  };
}

/**
 * Generate a unique username in `users` from a desired name / email / OAuth login.
 */
async function resolveUniqueUsername(db, rawBaseName) {
  const cleaned = String(rawBaseName || "user")
    .split("@")[0]
    .replace(/[^a-zA-Z0-9_-]/g, "")
    .slice(0, 24) || "user";

  let candidate = cleaned;
  let suffix = 2;
  while (true) {
    const existing = await db
      .prepare("SELECT username FROM users WHERE LOWER(username) = LOWER(?)")
      .bind(candidate)
      .first();
    if (!existing) return candidate;
    candidate = `${cleaned}_${suffix}`;
    suffix++;
  }
}

/**
 * Validate and rename a username across `users`, `airport_visits`, `user_passkeys`, and `user_oauth_accounts`.
 */
async function renameUsernameInDb(db, oldUsername, rawNewUsername) {
  const newUsername = String(rawNewUsername || "").trim();
  if (!newUsername) {
    return { error: "New username is required", status: 400 };
  }
  if (!/^[a-zA-Z0-9_.-]{2,32}$/.test(newUsername)) {
    return {
      error:
        "Username must be 2–32 characters and contain only letters, numbers, underscores, hyphens, or dots",
      status: 400,
    };
  }

  if (newUsername === oldUsername) {
    return { username: newUsername, changed: false };
  }

  // Check if another user already has this username (case-insensitive, allowing casing changes on own username)
  const conflict = await db
    .prepare(
      "SELECT username FROM users WHERE LOWER(username) = LOWER(?) AND LOWER(username) != LOWER(?)"
    )
    .bind(newUsername, oldUsername)
    .first();

  if (conflict) {
    return { error: `Username '${newUsername}' is already taken`, status: 409 };
  }

  await db.batch([
    db.prepare("PRAGMA defer_foreign_keys = ON"),
    db
      .prepare("UPDATE users SET username = ? WHERE username = ?")
      .bind(newUsername, oldUsername),
    db
      .prepare("UPDATE airport_visits SET username = ? WHERE username = ?")
      .bind(newUsername, oldUsername),
    db
      .prepare("UPDATE user_passkeys SET username = ? WHERE username = ?")
      .bind(newUsername, oldUsername),
    db
      .prepare("UPDATE user_oauth_accounts SET username = ? WHERE username = ?")
      .bind(newUsername, oldUsername),
    db
      .prepare("UPDATE user_sessions SET username = ? WHERE username = ?")
      .bind(newUsername, oldUsername),
    db
      .prepare("UPDATE user_api_keys SET username = ? WHERE username = ?")
      .bind(newUsername, oldUsername),
  ]);

  return { username: newUsername, changed: true };
}

/**
 * Calculate great-circle distance between two coordinates using the Haversine formula.
 */
function calculateDistanceKm(lat1, lon1, lat2, lon2) {
  if (
    lat1 == null ||
    lon1 == null ||
    lat2 == null ||
    lon2 == null ||
    !Number.isFinite(Number(lat1)) ||
    !Number.isFinite(Number(lon1)) ||
    !Number.isFinite(Number(lat2)) ||
    !Number.isFinite(Number(lon2))
  ) {
    return null;
  }
  const toRad = (deg) => (Number(deg) * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return Math.round(EARTH_RADIUS_KM * c * 10) / 10;
}

/**
 * Parse and normalize API key scopes into a validated array.
 */
function parseApiKeyScopes(rawScopes) {
  if (!rawScopes) return [...DEFAULT_API_KEY_SCOPES];
  const items = Array.isArray(rawScopes)
    ? rawScopes
    : String(rawScopes).split(",");
  const cleaned = [
    ...new Set(
      items
        .map((s) => String(s || "").trim().toLowerCase())
        .filter((s) => VALID_API_KEY_SCOPES.includes(s))
    ),
  ];
  return cleaned.length > 0 ? cleaned : [...DEFAULT_API_KEY_SCOPES];
}

/**
 * Check whether an authenticated principal satisfies a required scope.
 * Interactive sessions and `env.API_SECRET` carry full user scopes; `atk_...` keys are least-privilege.
 */
function hasRequiredScope(user, requiredScope) {
  if (!user) return false;
  if (!requiredScope) return true;
  if (user.authType !== "api_key") return true;

  const scopes = Array.isArray(user.scopes) ? user.scopes : DEFAULT_API_KEY_SCOPES;
  if (scopes.includes("admin") && user.isAdmin) {
    return true;
  }
  if (requiredScope === "account:read") {
    return scopes.includes("account:read") || scopes.includes("account:write");
  }
  return scopes.includes(requiredScope);
}

/**
 * Verify Bearer token against `user_api_keys`, `user_sessions`, or `users.session_token` in D1
 * (with fallback to env.API_SECRET), enforcing optional API key scopes and throttled background tracking.
 */
async function authenticateRequest(request, env, db, ctx = null, requiredScope = null) {
  const authHeader = request.headers.get("Authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return {
      user: null,
      errorResponse: jsonResponse(
        { error: "Unauthorized: Missing token" },
        { status: 401 },
        db
      ),
    };
  }

  const token = authHeader.slice("Bearer ".length).trim();
  if (!token) {
    return {
      user: null,
      errorResponse: jsonResponse(
        { error: "Unauthorized: Missing token" },
        { status: 401 },
        db
      ),
    };
  }

  const nowMs = Date.now();
  const scheduleBackground = (promise) => {
    const safePromise = Promise.resolve(promise).catch(() => {});
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(safePromise);
    }
  };

  // 1. Check if token is a Personal Access Token / API key (`atk_...`) via a single JOIN query
  if (token.startsWith("atk_")) {
    const keyHash = await sha256Hex(token);
    const joinedRow = await db
      .prepare(
        `SELECT u.*, k.id AS api_key_id, k.expires_at AS api_key_expires_at, k.last_used_at AS api_key_last_used_at, k.scopes AS api_key_scopes
         FROM user_api_keys k
         JOIN users u ON u.username = k.username
         WHERE k.key_hash = ?`
      )
      .bind(keyHash)
      .first();

    if (!joinedRow) {
      return {
        user: null,
        errorResponse: jsonResponse(
          { error: "Unauthorized: Invalid or revoked API key" },
          { status: 401 },
          db
        ),
      };
    }

    if (
      joinedRow.api_key_expires_at &&
      Number(joinedRow.api_key_expires_at) < nowMs
    ) {
      return {
        user: null,
        errorResponse: jsonResponse(
          { error: "Unauthorized: API key has expired" },
          { status: 401 },
          db
        ),
      };
    }

    const accountStatus = joinedRow.status || "approved";
    if (accountStatus !== "approved") {
      return {
        user: null,
        errorResponse: jsonResponse(
          {
            error: "Account is not approved",
            status: accountStatus,
          },
          { status: 403 },
          db
        ),
      };
    }

    // Throttle last_used_at writes to at most once every 5 minutes and register with ctx.waitUntil()
    const lastUsedMs = parseSqliteTimestampMs(joinedRow.api_key_last_used_at);
    if (!lastUsedMs || nowMs - lastUsedMs >= LAST_USED_UPDATE_INTERVAL_MS) {
      scheduleBackground(
        db
          .prepare(
            "UPDATE user_api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?"
          )
          .bind(joinedRow.api_key_id)
          .run()
      );
    }

    joinedRow.isAdmin = isUserAdmin(joinedRow);
    joinedRow.role = joinedRow.isAdmin ? "admin" : joinedRow.role || "user";
    joinedRow.status = accountStatus;
    joinedRow.authType = "api_key";
    joinedRow.apiKeyId = joinedRow.api_key_id;
    joinedRow.scopes = parseApiKeyScopes(joinedRow.api_key_scopes);

    if (requiredScope && !hasRequiredScope(joinedRow, requiredScope)) {
      return {
        user: null,
        errorResponse: jsonResponse(
          {
            error: `Forbidden: API key lacks required '${requiredScope}' scope for this endpoint`,
            required_scope: requiredScope,
          },
          { status: 403 },
          db
        ),
      };
    }

    return { user: joinedRow, errorResponse: null };
  }

  // 2. Check multi-device `user_sessions` table via a single JOIN query
  const joinedSession = await db
    .prepare(
      `SELECT u.*, s.id AS session_id, s.expires_at AS session_expires_at, s.last_used_at AS session_last_used_at
       FROM user_sessions s
       JOIN users u ON u.username = s.username
       WHERE s.token = ?`
    )
    .bind(token)
    .first();

  if (joinedSession) {
    if (
      joinedSession.session_expires_at &&
      Number(joinedSession.session_expires_at) < nowMs
    ) {
      scheduleBackground(
        db
          .prepare("DELETE FROM user_sessions WHERE id = ?")
          .bind(joinedSession.session_id)
          .run()
      );
      return {
        user: null,
        errorResponse: jsonResponse(
          { error: "Unauthorized: Session has expired" },
          { status: 401 },
          db
        ),
      };
    }

    const accountStatus = joinedSession.status || "approved";
    if (accountStatus !== "approved") {
      return {
        user: null,
        errorResponse: jsonResponse(
          {
            error:
              accountStatus === "pending"
                ? "Your account is awaiting admin approval"
                : "Your account is not approved",
            status: accountStatus,
            pending_approval: accountStatus === "pending",
          },
          { status: 403 },
          db
        ),
      };
    }

    // Throttle last_used_at updates to once per 5 minutes via ctx.waitUntil()
    const lastUsedMs = parseSqliteTimestampMs(joinedSession.session_last_used_at);
    if (!lastUsedMs || nowMs - lastUsedMs >= LAST_USED_UPDATE_INTERVAL_MS) {
      scheduleBackground(
        db
          .prepare(
            "UPDATE user_sessions SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?"
          )
          .bind(joinedSession.session_id)
          .run()
      );
    }

    joinedSession.isAdmin = isUserAdmin(joinedSession);
    joinedSession.role = joinedSession.isAdmin
      ? "admin"
      : joinedSession.role || "user";
    joinedSession.status = accountStatus;
    joinedSession.authType = "session";
    joinedSession.scopes = ["*"];
    joinedSession.currentSessionToken = token;
    joinedSession.currentSessionId = joinedSession.session_id;
    return { user: joinedSession, errorResponse: null };
  }

  // 3. Fallback: check legacy `users.session_token` column
  const legacyUser = await db
    .prepare("SELECT * FROM users WHERE session_token = ?")
    .bind(token)
    .first();

  if (legacyUser) {
    const accountStatus = legacyUser.status || "approved";
    if (accountStatus !== "approved") {
      return {
        user: null,
        errorResponse: jsonResponse(
          {
            error:
              accountStatus === "pending"
                ? "Your account is awaiting admin approval"
                : "Your account is not approved",
            status: accountStatus,
            pending_approval: accountStatus === "pending",
          },
          { status: 403 },
          db
        ),
      };
    }
    legacyUser.isAdmin = isUserAdmin(legacyUser);
    legacyUser.role = legacyUser.isAdmin ? "admin" : legacyUser.role || "user";
    legacyUser.status = accountStatus;
    legacyUser.authType = "session";
    legacyUser.scopes = ["*"];
    legacyUser.currentSessionToken = token;
    return { user: legacyUser, errorResponse: null };
  }

  // 4. Fallback: allow static env.API_SECRET for CLI / administrative tasks if configured
  if (env.API_SECRET && token === env.API_SECRET) {
    return {
      user: {
        username: null,
        isApiSecret: true,
        isAdmin: true,
        role: "admin",
        authType: "api_secret",
        scopes: ["*"],
      },
      errorResponse: null,
    };
  }

  return {
    user: null,
    errorResponse: jsonResponse(
      { error: "Unauthorized: Invalid or expired session" },
      { status: 401 },
      db
    ),
  };
}

let visitCacheEpoch = 1;
let airportsCacheEpoch = 1;

function buildVersionedCacheKey(url, domain = "visits") {
  const epoch = domain === "airports" ? airportsCacheEpoch : visitCacheEpoch;
  return new Request(
    `${url.origin}/__edge_cache/v${epoch}${url.pathname}${url.search}`,
    { method: "GET" }
  );
}

/**
 * Invalidate cached GET responses when visit data changes (bumps cache epoch to invalidate
 * all parameterized/paginated URLs and purges canonical edge URLs).
 */
function invalidateVisitCaches(cache, origin, usernames = []) {
  visitCacheEpoch += 1;
  const urlsToPurge = new Set([
    `${origin}/api/visits`,
    `${origin}/api/visits/airports`,
    `${origin}/api/visits/airports?distinct=true`,
    `${origin}/api/stats`,
  ]);

  for (const username of usernames) {
    if (username) {
      const encoded = encodeURIComponent(username);
      urlsToPurge.add(`${origin}/api/visits?username=${encoded}`);
      urlsToPurge.add(`${origin}/api/visits/airports?username=${encoded}`);
      urlsToPurge.add(`${origin}/api/visits/airports?username=${encoded}&distinct=true`);
      urlsToPurge.add(`${origin}/api/stats?username=${encoded}`);
    }
  }

  return Promise.all([...urlsToPurge].map((u) => cache.delete(u)));
}

function invalidateAirportCaches(cache, origin) {
  airportsCacheEpoch += 1;
  return cache.delete(`${origin}/api/airports`);
}

/**
 * Fetch reference airport metadata for a set of IATA codes in a single query.
 */
async function lookupAirportsMap(db, codes) {
  const uniqueCodes = [
    ...new Set(
      codes
        .filter(Boolean)
        .map((c) => String(c).trim().toUpperCase())
        .filter((c) => c.length > 0)
    ),
  ];
  const map = new Map();
  if (uniqueCodes.length === 0) return map;

  const placeholders = uniqueCodes.map(() => "?").join(", ");
  const { results } = await db
    .prepare(
      `SELECT iata_code, name, city, country, latitude, longitude FROM airports WHERE iata_code IN (${placeholders})`
    )
    .bind(...uniqueCodes)
    .all();

  for (const row of results || []) {
    map.set(row.iata_code.toUpperCase(), row);
  }
  return map;
}

/**
 * Find the closest airports in the `airports` reference table to a given GPS (latitude, longitude) point.
 * Uses an indexed SQL bounding-box query first (`idx_airports_lat_lon`), falling back to a full scan only if needed.
 */
async function findNearestAirports(db, lat, lon, limit = 5, maxKm = null) {
  const numLat = Number(lat);
  const numLon = Number(lon);
  if (!isValidCoordinatePair(numLat, numLon)) {
    return [];
  }

  const clampedLimit = Math.max(1, Math.min(Number(limit) || 5, 50));
  const latDelta =
    maxKm != null && Number.isFinite(maxKm) && maxKm > 0 && maxKm < 330
      ? Math.max(0.5, (maxKm / 111.0) * 1.25)
      : 3.5;
  const minLat = Math.max(-90, numLat - latDelta);
  const maxLat = Math.min(90, numLat + latDelta);
  const cosLat = Math.max(0.1, Math.cos((numLat * Math.PI) / 180));
  const lonDelta = Math.min(180, latDelta / cosLat);
  const minLon = numLon - lonDelta;
  const maxLon = numLon + lonDelta;

  let candidateRows;
  if (minLon >= -180 && maxLon <= 180) {
    const { results } = await db
      .prepare(
        `SELECT iata_code, name, city, country, latitude, longitude
         FROM airports
         WHERE latitude BETWEEN ? AND ? AND longitude BETWEEN ? AND ?`
      )
      .bind(minLat, maxLat, minLon, maxLon)
      .all();
    candidateRows = results || [];
  } else {
    const wrappedMinLon = minLon < -180 ? minLon + 360 : minLon;
    const wrappedMaxLon = maxLon > 180 ? maxLon - 360 : maxLon;
    const { results } = await db
      .prepare(
        `SELECT iata_code, name, city, country, latitude, longitude
         FROM airports
         WHERE latitude BETWEEN ? AND ? AND (longitude >= ? OR longitude <= ?)`
      )
      .bind(minLat, maxLat, wrappedMinLon, wrappedMaxLon)
      .all();
    candidateRows = results || [];
  }

  const rankRows = (rows) => {
    const out = [];
    for (const row of rows) {
      const distKm = calculateDistanceKm(numLat, numLon, row.latitude, row.longitude);
      if (distKm != null && (maxKm == null || !Number.isFinite(maxKm) || distKm <= maxKm)) {
        out.push({
          ...row,
          distance_from_location_km: distKm,
          distance_from_location_miles: Math.round(distKm * KM_TO_MILES * 10) / 10,
        });
      }
    }
    out.sort((a, b) => a.distance_from_location_km - b.distance_from_location_km);
    return out;
  };

  let ranked = rankRows(candidateRows);

  // Fallback to full scan only if bounding box returned fewer than requested and radius isn't bounded within the box
  if (ranked.length < clampedLimit && (maxKm == null || !Number.isFinite(maxKm) || maxKm > 330)) {
    const { results: allRows } = await db
      .prepare(
        "SELECT iata_code, name, city, country, latitude, longitude FROM airports WHERE latitude IS NOT NULL AND longitude IS NOT NULL"
      )
      .all();
    ranked = rankRows(allRows || []);
  }

  return ranked.slice(0, clampedLimit);
}

/**
 * Common 2-letter IATA airline code -> 3-letter ICAO callsign prefix map
 * so IATA flight numbers like `BA968`, `U28541`, or `FR1234` resolve cleanly against ADSBdb.
 */
const IATA_TO_ICAO_AIRLINES = {
  BA: "BAW",
  U2: "EZY",
  EZ: "EZY",
  FR: "RYR",
  RK: "RUK",
  VS: "VIR",
  EI: "EIN",
  LS: "EXS",
  BY: "TOM",
  MT: "TOM",
  LM: "LOG",
  SI: "BCI",
  GR: "AUR",
  T3: "EZE",
  KL: "KLM",
  LH: "DLH",
  EW: "EWG",
  AF: "AFR",
  IB: "IBE",
  VY: "VLG",
  UX: "AEA",
  AZ: "ITY",
  LX: "SWR",
  OS: "AUA",
  SN: "BEL",
  SK: "SAS",
  AY: "FIN",
  DY: "NOZ",
  D8: "NSZ",
  TP: "TAP",
  A3: "AEE",
  LO: "LOT",
  BT: "BTI",
  W6: "WZZ",
  W9: "WUK",
  W4: "WMT",
  FI: "ICE",
  TK: "THY",
  PC: "PGT",
  AA: "AAL",
  DL: "DAL",
  UA: "UAL",
  WN: "SWA",
  B6: "JBU",
  AS: "ASA",
  AC: "ACA",
  WS: "WJA",
  EK: "UAE",
  QR: "QTR",
  EY: "ETD",
  SQ: "SIA",
  CX: "CPA",
  QF: "QFA",
  NZ: "ANZ",
  NH: "ANA",
  JL: "JAL",
};

const FLIGHT_ROUTE_CACHE = new Map();
const FLIGHT_ROUTE_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours
const MAX_FLIGHT_ROUTE_CACHE_ENTRIES = 250;

function setFlightRouteCacheEntry(key, routePayload) {
  const nowMs = Date.now();
  if (FLIGHT_ROUTE_CACHE.size >= MAX_FLIGHT_ROUTE_CACHE_ENTRIES) {
    for (const [k, v] of FLIGHT_ROUTE_CACHE.entries()) {
      if (v.expiresAt <= nowMs) {
        FLIGHT_ROUTE_CACHE.delete(k);
      }
    }
    if (FLIGHT_ROUTE_CACHE.size >= MAX_FLIGHT_ROUTE_CACHE_ENTRIES) {
      const oldestKey = FLIGHT_ROUTE_CACHE.keys().next().value;
      FLIGHT_ROUTE_CACHE.delete(oldestKey);
    }
  }
  FLIGHT_ROUTE_CACHE.set(key, {
    data: routePayload,
    expiresAt: nowMs + FLIGHT_ROUTE_CACHE_TTL_MS,
  });
}

/**
 * Resolve a flight number / callsign (e.g., `BA968` or `BAW968`) to its origin and destination IATA codes.
 * 1. Checks the bounded in-memory isolate flight route cache (`FLIGHT_ROUTE_CACHE`).
 * 2. Queries the free public ADSBdb Callsign API (`https://api.adsbdb.com/v0/callsign/{CALLSIGN}`) with a 3s timeout
 *    and automatically upserts any missing origin/destination airport into the D1 `airports` reference table in a single batch.
 * 3. Falls back to previously logged flights with the same `flight_number` in D1 `airport_visits`.
 */
async function resolveFlightRoute(db, rawFlightNumber) {
  const cleaned = String(rawFlightNumber || "")
    .trim()
    .toUpperCase()
    .replace(/\s+/g, "");
  if (!cleaned || cleaned.length > MAX_FLIGHT_NUMBER_LENGTH) return null;

  const cachedRoute = FLIGHT_ROUTE_CACHE.get(cleaned);
  if (cachedRoute) {
    if (cachedRoute.expiresAt > Date.now()) {
      return cachedRoute.data;
    }
    FLIGHT_ROUTE_CACHE.delete(cleaned);
  }

  // Build candidate callsigns to try (e.g. BA968 -> ["BAW968", "BA968"], W43304 -> ["WMT3304", "WZZ3304", "WUK3304", "W43304"])
  const candidates = [];
  const match = cleaned.match(/^([A-Z]{3}|[A-Z0-9]{2})0*(\d+[A-Z]?)$/);
  if (match) {
    const [, prefix, numPart] = match;
    const mappedIcao = IATA_TO_ICAO_AIRLINES[prefix];
    if (mappedIcao) {
      candidates.push(`${mappedIcao}${numPart}`);
    }
    // Multi-subsidiary European carriers (Wizz Air: WMT/WZZ/WUK, easyJet: EZY/EJU/EZS, Ryanair: RYR/RUK)
    if (["W4", "W6", "W9", "WMT", "WZZ", "WUK"].includes(prefix)) {
      for (const sub of ["WMT", "WZZ", "WUK"]) {
        if (!candidates.includes(`${sub}${numPart}`)) candidates.push(`${sub}${numPart}`);
      }
    } else if (["U2", "EZ", "EZY", "EJU", "EZS"].includes(prefix)) {
      for (const sub of ["EZY", "EJU", "EZS"]) {
        if (!candidates.includes(`${sub}${numPart}`)) candidates.push(`${sub}${numPart}`);
      }
    } else if (["FR", "RK", "RYR", "RUK"].includes(prefix)) {
      for (const sub of ["RYR", "RUK"]) {
        if (!candidates.includes(`${sub}${numPart}`)) candidates.push(`${sub}${numPart}`);
      }
    }
    if (!candidates.includes(`${prefix}${numPart}`)) {
      candidates.push(`${prefix}${numPart}`);
    }
  }
  if (!candidates.includes(cleaned)) {
    candidates.push(cleaned);
  }

  for (const callsign of candidates) {
    try {
      const res = await fetchWithTimeout(
        `https://api.adsbdb.com/v0/callsign/${encodeURIComponent(callsign)}`,
        {
          headers: {
            Accept: "application/json",
            "User-Agent": "Airport-Tracker-Worker",
          },
        },
        3000
      );
      if (!res.ok) continue;

      const data = await res.json();
      const route = data?.response?.flightroute;
      if (!route) continue;

      const orig = route.origin || null;
      const dest = route.destination || null;
      const origIata = orig?.iata_code
        ? String(orig.iata_code).trim().toUpperCase()
        : null;
      const destIata = dest?.iata_code
        ? String(dest.iata_code).trim().toUpperCase()
        : null;

      if (!origIata && !destIata) continue;

      // Auto-upsert origin and destination airports into `airports` in a single D1 batch round-trip
      const upsertStmts = [];
      for (const ap of [orig, dest]) {
        if (
          ap &&
          ap.iata_code &&
          ap.name &&
          isValidCoordinatePair(ap.latitude, ap.longitude)
        ) {
          upsertStmts.push(
            db
              .prepare(
                `INSERT INTO airports (iata_code, name, city, country, latitude, longitude)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(iata_code) DO NOTHING`
              )
              .bind(
                String(ap.iata_code).trim().toUpperCase(),
                String(ap.name).slice(0, MAX_NAME_LENGTH),
                ap.municipality ? String(ap.municipality).slice(0, MAX_NAME_LENGTH) : null,
                ap.country_name ? String(ap.country_name).slice(0, MAX_NAME_LENGTH) : null,
                Number(ap.latitude),
                Number(ap.longitude)
              )
          );
        }
      }
      if (upsertStmts.length > 0) {
        try {
          await db.batch(upsertStmts);
          airportsCacheEpoch += 1;
        } catch {
          // Non-fatal if airports table is read-only or unavailable
        }
      }

      const routePayload = {
        source: "adsbdb",
        flight_number: cleaned,
        callsign_icao: route.callsign_icao || callsign,
        callsign_iata: route.callsign_iata || cleaned,
        airline_name: route.airline?.name || null,
        origin_iata: origIata,
        origin_name: orig?.name || null,
        origin_city: orig?.municipality || null,
        origin_country: orig?.country_name || null,
        destination_iata: destIata,
        destination_name: dest?.name || null,
        destination_city: dest?.municipality || null,
        destination_country: dest?.country_name || null,
        distance_km:
          orig?.latitude != null && dest?.latitude != null
            ? calculateDistanceKm(
                orig.latitude,
                orig.longitude,
                dest.latitude,
                dest.longitude
              )
            : null,
      };
      setFlightRouteCacheEntry(cleaned, routePayload);
      return routePayload;
    } catch {
      // Try next candidate or fall back to local D1 history
    }
  }

  // Fallback: check if this flight_number has ever been logged in `airport_visits`
  try {
    const previous = await db
      .prepare(
        `SELECT origin_iata, iata_code, distance_km
         FROM airport_visits
         WHERE UPPER(flight_number) = ? AND origin_iata IS NOT NULL
         ORDER BY visit_date DESC, id DESC
         LIMIT 1`
      )
      .bind(cleaned)
      .first();

    if (previous) {
      return {
        source: "history",
        flight_number: cleaned,
        origin_iata: previous.origin_iata
          ? String(previous.origin_iata).trim().toUpperCase()
          : null,
        destination_iata: previous.iata_code
          ? String(previous.iata_code).trim().toUpperCase()
          : null,
        distance_km: previous.distance_km ?? null,
      };
    }
  } catch {
    // Non-fatal
  }

  return null;
}

/**
 * Verify a reCAPTCHA Enterprise (or v3 siteverify) token and return { ok, score, action, errorResponse }.
 */
async function verifyRecaptchaToken(
  request,
  env,
  recaptchaToken,
  expectedActions = ["signup", "register", "login", "password_reset"],
  db = null
) {
  const apiKey =
    env.RECAPTCHA_API_KEY ||
    (env.RECAPTCHA_SECRET_KEY &&
    String(env.RECAPTCHA_SECRET_KEY).startsWith("AIza")
      ? env.RECAPTCHA_SECRET_KEY
      : null);
  const legacySecret =
    !apiKey && env.RECAPTCHA_SECRET_KEY ? env.RECAPTCHA_SECRET_KEY : null;

  if (!apiKey && !legacySecret) {
    return { ok: true, skipped: true };
  }

  if (!recaptchaToken) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        { error: "reCAPTCHA verification token is required" },
        { status: 400 },
        db
      ),
    };
  }

  const normalizedAllowed = expectedActions.map((a) =>
    String(a).toLowerCase()
  );
  const primaryExpectedAction = normalizedAllowed[0] || "login";
  const minScore = Number(env.RECAPTCHA_MIN_SCORE || 0.5);

  if (apiKey) {
    const siteKey = env.RECAPTCHA_SITE_KEY;
    const projectId = env.RECAPTCHA_PROJECT_ID;
    if (!siteKey || !projectId) {
      return {
        ok: false,
        errorResponse: jsonResponse(
          { error: "reCAPTCHA Enterprise is misconfigured on this server" },
          { status: 503 },
          db
        ),
      };
    }
    const assessmentRes = await fetchWithTimeout(
      `https://recaptchaenterprise.googleapis.com/v1/projects/${encodeURIComponent(
        projectId
      )}/assessments?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          event: {
            token: String(recaptchaToken),
            expectedAction: primaryExpectedAction,
            siteKey,
          },
        }),
      },
      4000
    );

    const assessmentData = await assessmentRes.json();
    const tokenProps = assessmentData?.tokenProperties;
    const score = assessmentData?.riskAnalysis?.score;
    const returnedAction = tokenProps?.action
      ? String(tokenProps.action).toLowerCase()
      : "";
    const actionMatches =
      !returnedAction || normalizedAllowed.includes(returnedAction);

    if (
      !assessmentRes.ok ||
      !tokenProps?.valid ||
      !actionMatches ||
      (typeof score === "number" && score < minScore)
    ) {
      return {
        ok: false,
        score: score ?? null,
        action: returnedAction || null,
        errorResponse: jsonResponse(
          {
            error:
              "reCAPTCHA Enterprise verification failed. Automated request blocked.",
            invalid_reason: tokenProps?.invalidReason || null,
          },
          { status: 403 },
          db
        ),
      };
    }

    return {
      ok: true,
      score: score ?? null,
      action: returnedAction || primaryExpectedAction,
    };
  }

  const verifyForm = new URLSearchParams({
    secret: legacySecret,
    response: String(recaptchaToken),
  });
  const clientIp = request.headers.get("CF-Connecting-IP");
  if (clientIp) {
    verifyForm.set("remoteip", clientIp);
  }
  const verifyRes = await fetchWithTimeout(
    "https://www.google.com/recaptcha/api/siteverify",
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: verifyForm.toString(),
    },
    4000
  );
  const verifyData = await verifyRes.json();
  if (
    !verifyData.success ||
    (typeof verifyData.score === "number" && verifyData.score < minScore)
  ) {
    return {
      ok: false,
      score: verifyData.score ?? null,
      errorResponse: jsonResponse(
        { error: "reCAPTCHA verification failed. Automated request blocked." },
        { status: 403 },
        db
      ),
    };
  }

  return {
    ok: true,
    score: verifyData.score ?? null,
    action: verifyData.action || primaryExpectedAction,
  };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const originHeader = request.headers.get("Origin");

    // Handle CORS preflight requests with route-aware Origin allowlisting
    if (request.method === "OPTIONS") {
      const requestedMethod = (
        request.headers.get("Access-Control-Request-Method") || "GET"
      )
        .trim()
        .toUpperCase();
      const requestedHeaders = (
        request.headers.get("Access-Control-Request-Headers") || ""
      ).toLowerCase();
      const isPublicPreflight =
        isPublicReadRoute(requestedMethod, url.pathname) &&
        !requestedHeaders.includes("authorization");

      if (isPublicPreflight) {
        return new Response(null, { status: 204, headers: PUBLIC_CORS_HEADERS });
      }

      if (!originHeader) {
        return new Response(null, { status: 204, headers: RESTRICTED_BASE_HEADERS });
      }

      if (!isAllowedBrowserOrigin(originHeader, url, env)) {
        return jsonResponse(
          { error: "Forbidden: Cross-origin preflight from untrusted origin blocked" },
          { status: 403 }
        );
      }

      return new Response(null, {
        status: 204,
        headers: {
          ...RESTRICTED_BASE_HEADERS,
          "Access-Control-Allow-Origin": originHeader,
          Vary: "Origin",
        },
      });
    }

    const publicRead = isPublicReadRoute(request.method, url.pathname);
    let allowOriginValue = null;

    if (publicRead) {
      allowOriginValue = "*";
    } else if (originHeader) {
      if (!isAllowedBrowserOrigin(originHeader, url, env)) {
        return jsonResponse(
          { error: "Forbidden: Cross-origin request from untrusted origin blocked" },
          { status: 403 }
        );
      }
      allowOriginValue = originHeader;
    }

    const response = await handleRequest(request, env, ctx, url);
    return attachCorsOriginHeaders(response, allowOriginValue);
  },
};

async function handleRequest(request, env, ctx, url) {
    const cache = caches.default;

    // Use D1 Sessions API for Global Read Replication support (with fallback)
    const bookmark = request.headers.get("x-d1-bookmark") ?? "first-unconstrained";
    const db = typeof env.DB.withSession === "function" ? env.DB.withSession(bookmark) : env.DB;
    const respond = (data, init = {}) => jsonResponse(data, init, db);

    const cacheHeaders = (extraHeaders = {}) => ({
      ...PUBLIC_CORS_HEADERS,
      "Cache-Control": "public, max-age=60, s-maxage=300, stale-while-revalidate=600",
      ...(typeof db.getBookmark === "function" && db.getBookmark()
        ? { "x-d1-bookmark": db.getBookmark() }
        : {}),
      ...extraHeaders,
    });

    // =========================================================================
    // GET /api/health - Lightweight JSON health check
    // =========================================================================
    if (request.method === "GET" && url.pathname === "/api/health") {
      return respond({ status: "ok", service: "airport-tracker" });
    }

    // =========================================================================
    // POST /api/recaptcha/assess - Verify a reCAPTCHA Enterprise token & request score
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/recaptcha/assess") {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        "recaptcha",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const token = body.recaptcha_token || body.token || "";
        const action = body.action ? String(body.action).toLowerCase() : "login";
        const result = await verifyRecaptchaToken(
          request,
          env,
          token,
          [action, "login", "signup", "register", "password_reset"],
          db
        );
        if (!result.ok && result.errorResponse) {
          return result.errorResponse;
        }
        return respond({
          success: true,
          score: result.score ?? null,
          action: result.action || action,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/recaptcha/assess", db);
      }
    }

    // =========================================================================
    // POST /api/login - Validate credentials (+ optional TOTP) & issue session token
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/login") {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        "login",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const { username, password, totp_code, recaptcha_token } = body;

        if (!username || !password) {
          return respond(
            { error: "Username and password are required" },
            { status: 400 }
          );
        }

        if (String(password).length > MAX_PASSWORD_LENGTH) {
          return respond(
            { error: `Password must not exceed ${MAX_PASSWORD_LENGTH} characters` },
            { status: 400 }
          );
        }

        // Enforce reCAPTCHA whenever RECAPTCHA_API_KEY or RECAPTCHA_SECRET_KEY is configured
        const recaptchaCheck = await verifyRecaptchaToken(
          request,
          env,
          recaptcha_token,
          ["login"],
          db
        );
        if (!recaptchaCheck.ok && recaptchaCheck.errorResponse) {
          return recaptchaCheck.errorResponse;
        }

        const user = await db
          .prepare("SELECT * FROM users WHERE username = ?")
          .bind(String(username).trim())
          .first();

        if (!user) {
          return respond(
            { error: "Invalid username or password" },
            { status: 401 }
          );
        }

        // Check if account is temporarily locked due to brute-force attempts
        const lockoutResponse = checkAccountLockout(user, db);
        if (lockoutResponse) return lockoutResponse;

        // Verify password against PBKDF2-SHA256 hash (or auto-migrate legacy plaintext password)
        const isPasswordValid = await verifyUserPassword(db, user, password);
        if (!isPasswordValid) {
          const failInfo = await recordFailedLoginAttempt(db, user);
          if (failInfo && failInfo.locked) {
            return respond(
              {
                error: "Too many failed login attempts. Account locked for 15 minutes.",
                locked: true,
                retry_after_seconds: Math.ceil(LOCKOUT_DURATION_MS / 1000),
              },
              { status: 429 }
            );
          }
          return respond(
            {
              error: "Invalid username or password",
              remaining_attempts: failInfo ? failInfo.remaining_attempts : undefined,
            },
            { status: 401 }
          );
        }

        // Enforce admin approval status before allowing login
        const accountStatus = user.status || "approved";
        if (accountStatus === "pending") {
          return respond(
            {
              error: "Your account is awaiting admin approval before you can sign in.",
              status: "pending",
              pending_approval: true,
              username: user.username,
            },
            { status: 403 }
          );
        }
        if (accountStatus !== "approved") {
          return respond(
            {
              error: "Your account request was not approved.",
              status: accountStatus,
            },
            { status: 403 }
          );
        }

        // If user has enrolled Microsoft/Yubico Authenticator TOTP, verify the 6-digit code
        if (user.totp_secret) {
          if (!totp_code) {
            return respond(
              { error: "6-digit Authenticator code required", requires_totp: true },
              { status: 401 }
            );
          }
          const isValidTotp = await verifyTotp(user.totp_secret, totp_code);
          if (!isValidTotp) {
            const failInfo = await recordFailedLoginAttempt(db, user);
            if (failInfo && failInfo.locked) {
              return respond(
                {
                  error:
                    "Too many failed Authenticator code attempts. Account locked for 15 minutes.",
                  locked: true,
                  retry_after_seconds: Math.ceil(LOCKOUT_DURATION_MS / 1000),
                },
                { status: 429 }
              );
            }
            return respond(
              {
                error: "Invalid 6-digit Authenticator code",
                remaining_attempts: failInfo ? failInfo.remaining_attempts : undefined,
              },
              { status: 401 }
            );
          }
        }

        await clearFailedLoginAttempts(db, user.username);
        const session = await createUserSession(db, request, user.username);

        const adminFlag = isUserAdmin(user);
        return respond({
          success: true,
          token: session.token,
          expires_at: session.expires_at,
          username: user.username,
          role: adminFlag ? "admin" : user.role || "user",
          is_admin: adminFlag,
          status: accountStatus,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/login", db);
      }
    }

    // =========================================================================
    // POST /api/register - Request a new account (Requires Admin Approval)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/register") {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        "register",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const { username, password, email, recaptcha_token } = body;
        const cleanUsername = String(username || "").trim();

        if (!cleanUsername || !password) {
          return respond(
            { error: "Username and password are required" },
            { status: 400 }
          );
        }

        if (!isValidUsernameFormat(cleanUsername)) {
          return respond(
            {
              error:
                "Username must be 2–32 characters and contain only letters, numbers, underscores, hyphens, or dots",
            },
            { status: 400 }
          );
        }

        const pwStr = String(password);
        if (pwStr.length < 8 || pwStr.length > MAX_PASSWORD_LENGTH) {
          return respond(
            {
              error: `Password must be between 8 and ${MAX_PASSWORD_LENGTH} characters long`,
            },
            { status: 400 }
          );
        }

        const cleanEmail = email ? String(email).trim() : null;
        if (cleanEmail && !isValidEmailFormat(cleanEmail)) {
          return respond(
            { error: "Invalid email address format" },
            { status: 400 }
          );
        }

        // Verify reCAPTCHA Enterprise (or v3 fallback) token when RECAPTCHA_API_KEY or RECAPTCHA_SECRET_KEY is configured
        const recaptchaCheck = await verifyRecaptchaToken(
          request,
          env,
          recaptcha_token,
          ["signup", "register"],
          db
        );
        if (!recaptchaCheck.ok && recaptchaCheck.errorResponse) {
          return recaptchaCheck.errorResponse;
        }

        const existing = await db
          .prepare("SELECT username, status FROM users WHERE LOWER(username) = LOWER(?)")
          .bind(cleanUsername)
          .first();

        if (existing) {
          return respond(
            { error: "That username is already registered or awaiting approval" },
            { status: 409 }
          );
        }

        const passwordHash = await hashPassword(pwStr);
        await db
          .prepare(
            "INSERT INTO users (username, password, email, role, status) VALUES (?, ?, ?, 'user', 'pending')"
          )
          .bind(cleanUsername, passwordHash, cleanEmail)
          .run();

        return respond(
          {
            success: true,
            pending_approval: true,
            status: "pending",
            username: cleanUsername,
            message: "Account request submitted. An administrator must approve your account before you can sign in.",
          },
          { status: 202 }
        );
      } catch (err) {
        return serverErrorResponse(err, "POST /api/register", db);
      }
    }

    // =========================================================================
    // GET /api/oauth/providers & POST /api/oauth/options - OAuth state & config
    // =========================================================================
    if (
      (request.method === "GET" && url.pathname === "/api/oauth/providers") ||
      ((request.method === "GET" || request.method === "POST") &&
        url.pathname === "/api/oauth/options")
    ) {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        "oauth-options",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      let requestedProvider = url.searchParams.get("provider");
      let redirectUri = url.searchParams.get("redirect_uri");

      if (request.method === "POST") {
        const { data: body, errorResponse: jsonErr } = await parseJsonBody(
          request,
          db,
          { optional: true }
        );
        if (jsonErr) return jsonErr;
        requestedProvider = body.provider || requestedProvider;
        redirectUri = body.redirect_uri || redirectUri;
      }

      try {
        const provider = requestedProvider
          ? String(requestedProvider).toLowerCase().trim()
          : "all";

        if (provider !== "all" && !SUPPORTED_OAUTH_PROVIDERS.includes(provider)) {
          return respond(
            {
              error: `Unsupported OAuth provider '${provider}'. Supported: ${SUPPORTED_OAUTH_PROVIDERS.join(", ")}`,
            },
            { status: 400 }
          );
        }

        if (redirectUri && String(redirectUri).length > 512) {
          return respond(
            { error: "redirect_uri exceeds maximum length" },
            { status: 400 }
          );
        }

        const nowMs = Date.now();
        // Clean up expired CSRF states older than 15 minutes
        await db
          .prepare("DELETE FROM oauth_states WHERE created_at < ?")
          .bind(nowMs - OAUTH_STATE_TTL_MS)
          .run();

        const state = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(24)));
        await db
          .prepare(
            "INSERT INTO oauth_states (state, provider, redirect_uri, created_at) VALUES (?, ?, ?, ?)"
          )
          .bind(state, provider, redirectUri || null, nowMs)
          .run();

        return respond({
          state,
          providers: {
            github: {
              enabled: true,
              client_id: env.GITHUB_CLIENT_ID || null,
            },
            google: {
              enabled: true,
              client_id: env.GOOGLE_CLIENT_ID || null,
            },
            microsoft: {
              enabled: true,
              client_id: env.MICROSOFT_CLIENT_ID || null,
            },
            apple: {
              enabled: true,
              client_id: env.APPLE_CLIENT_ID || null,
            },
          },
        });
      } catch (err) {
        return serverErrorResponse(err, "OAuth options", db);
      }
    }

    // =========================================================================
    // POST /api/oauth/login - Sign in via OAuth or create a 'pending' account
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/oauth/login") {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        "oauth-login",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        let provider = String(body.provider || "").toLowerCase().trim();

        // Enforce one-time CSRF state nonce issued by /api/oauth/providers or /api/oauth/options
        if (!body.state || typeof body.state !== "string") {
          return respond(
            { error: "Missing required OAuth CSRF state parameter" },
            { status: 400 }
          );
        }

        const stateRow = await db
          .prepare("SELECT * FROM oauth_states WHERE state = ?")
          .bind(body.state)
          .first();

        if (!stateRow) {
          return respond(
            { error: "Invalid or expired OAuth state parameter" },
            { status: 401 }
          );
        }

        // Consume one-time state token immediately to prevent replay
        await db
          .prepare("DELETE FROM oauth_states WHERE state = ?")
          .bind(body.state)
          .run();

        if (Date.now() - Number(stateRow.created_at) > OAUTH_STATE_TTL_MS) {
          return respond(
            { error: "OAuth state parameter has expired" },
            { status: 401 }
          );
        }

        if (
          stateRow.provider &&
          stateRow.provider !== "all" &&
          SUPPORTED_OAUTH_PROVIDERS.includes(stateRow.provider)
        ) {
          if (provider && provider !== stateRow.provider) {
            return respond(
              { error: "OAuth provider does not match issued state parameter" },
              { status: 400 }
            );
          }
          provider = stateRow.provider;
        }

        if (!SUPPORTED_OAUTH_PROVIDERS.includes(provider)) {
          return respond(
            {
              error: `Invalid or missing OAuth provider. Supported: ${SUPPORTED_OAUTH_PROVIDERS.join(", ")}`,
            },
            { status: 400 }
          );
        }

        // Identity claims MUST come strictly from server-side OAuth code exchange or verified OIDC JWT
        let verifiedIdentity = null;
        if (body.code) {
          if (provider === "github") {
            verifiedIdentity = await exchangeGitHubCode(
              body.code,
              body.redirect_uri,
              env
            );
          } else if (provider === "google") {
            verifiedIdentity = await exchangeGoogleCode(
              body.code,
              body.redirect_uri,
              env
            );
          } else if (provider === "microsoft") {
            verifiedIdentity = await exchangeMicrosoftCode(
              body.code,
              body.redirect_uri,
              env
            );
          } else {
            return respond(
              { error: `Authorization code exchange is not supported for '${provider}'; provide a signed id_token` },
              { status: 400 }
            );
          }
        } else if (body.id_token) {
          verifiedIdentity = await verifyAndDecodeIdToken(
            body.id_token,
            provider,
            env
          );
        } else {
          return respond(
            { error: "OAuth login requires an authorization code or signed OIDC id_token" },
            { status: 400 }
          );
        }

        const providerUserId = String(verifiedIdentity.provider_user_id || "").trim();
        const email = verifiedIdentity.email ? String(verifiedIdentity.email).trim() : null;
        const displayName = verifiedIdentity.display_name || null;

        if (!providerUserId) {
          return respond(
            { error: "Verified OAuth identity did not contain a subject ID" },
            { status: 401 }
          );
        }

        // 1. Check if this OAuth account is already linked to a user by (provider, provider_user_id)
        const existingOAuth = await db
          .prepare(
            `SELECT * FROM user_oauth_accounts
             WHERE provider = ? AND LOWER(provider_user_id) = LOWER(?)`
          )
          .bind(provider, providerUserId)
          .first();

        if (existingOAuth) {
          const user = await db
            .prepare("SELECT * FROM users WHERE username = ?")
            .bind(existingOAuth.username)
            .first();

          if (!user) {
            return respond({ error: "Linked user account no longer exists" }, { status: 404 });
          }

          const lockoutResponse = checkAccountLockout(user, db);
          if (lockoutResponse) return lockoutResponse;

          const accountStatus = user.status || "approved";
          if (accountStatus === "pending") {
            return respond(
              {
                success: false,
                pending_approval: true,
                status: "pending",
                username: user.username,
                provider,
                error: "Your account is awaiting admin approval before you can sign in.",
              },
              { status: 403 }
            );
          }
          if (accountStatus !== "approved") {
            return respond(
              {
                success: false,
                status: accountStatus,
                error: "Your account request was not approved by an administrator.",
              },
              { status: 403 }
            );
          }

          // Enforce Authenticator TOTP whenever enabled on the user's account
          if (user.totp_secret) {
            if (!body.totp_code) {
              return respond(
                { error: "6-digit Authenticator code required", requires_totp: true },
                { status: 401 }
              );
            }
            const isValidTotp = await verifyTotp(user.totp_secret, body.totp_code);
            if (!isValidTotp) {
              const failInfo = await recordFailedLoginAttempt(db, user);
              if (failInfo && failInfo.locked) {
                return respond(
                  {
                    error:
                      "Too many failed Authenticator code attempts. Account locked for 15 minutes.",
                    locked: true,
                    retry_after_seconds: Math.ceil(LOCKOUT_DURATION_MS / 1000),
                  },
                  { status: 429 }
                );
              }
              return respond(
                {
                  error: "Invalid 6-digit Authenticator code",
                  remaining_attempts: failInfo ? failInfo.remaining_attempts : undefined,
                },
                { status: 401 }
              );
            }
          }

          await clearFailedLoginAttempts(db, user.username);
          const session = await createUserSession(db, request, user.username);

          const adminFlag = isUserAdmin(user);
          return respond({
            success: true,
            token: session.token,
            expires_at: session.expires_at,
            username: user.username,
            provider,
            role: adminFlag ? "admin" : user.role || "user",
            is_admin: adminFlag,
            status: accountStatus,
          });
        }

        // 2. New OAuth user: create a 'pending' user in `users` awaiting admin approval
        const candidateUsername = await resolveUniqueUsername(
          db,
          body.username || displayName || email || `${provider}_user`
        );

        await db.batch([
          db
            .prepare(
              "INSERT INTO users (username, password, email, role, status) VALUES (?, '', ?, 'user', 'pending')"
            )
            .bind(candidateUsername, email),
          db
            .prepare(
              `INSERT INTO user_oauth_accounts (username, provider, provider_user_id, email, display_name)
               VALUES (?, ?, ?, ?, ?)`
            )
            .bind(candidateUsername, provider, providerUserId, email, displayName),
        ]);

        return respond(
          {
            success: false,
            pending_approval: true,
            status: "pending",
            username: candidateUsername,
            provider,
            message:
              "Your OAuth account has been registered and is awaiting admin approval before you can sign in.",
          },
          { status: 202 }
        );
      } catch (err) {
        return serverErrorResponse(err, "POST /api/oauth/login", db);
      }
    }

    // =========================================================================
    // POST /api/oauth/link & DELETE /api/oauth/link - Link/Unlink OAuth (Protected)
    // =========================================================================
    if (
      (request.method === "POST" || request.method === "DELETE") &&
      url.pathname === "/api/oauth/link"
    ) {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to link OAuth providers" },
          { status: 400 }
        );
      }

      try {
        if (request.method === "DELETE") {
          const { data: body, errorResponse: jsonErr } = await parseJsonBody(
            request,
            db,
            { optional: true }
          );
          if (jsonErr) return jsonErr;

          const provider = String(
            url.searchParams.get("provider") || body.provider || ""
          )
            .toLowerCase()
            .trim();
          const accountId = url.searchParams.get("id") || body.id || null;

          if (accountId) {
            await db
              .prepare("DELETE FROM user_oauth_accounts WHERE username = ? AND id = ?")
              .bind(user.username, accountId)
              .run();
          } else if (provider) {
            await db
              .prepare("DELETE FROM user_oauth_accounts WHERE username = ? AND provider = ?")
              .bind(user.username, provider)
              .run();
          } else {
            return respond(
              { error: "Specify provider or id to unlink" },
              { status: 400 }
            );
          }

          const updatedAccounts = await getUserOAuthAccounts(db, user.username);
          return respond({
            success: true,
            oauth_accounts: updatedAccounts,
          });
        }

        // POST /api/oauth/link - Link a verified OAuth provider to the signed-in user
        const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
        if (jsonErr) return jsonErr;

        let provider = String(body.provider || "").toLowerCase().trim();

        if (!body.state || typeof body.state !== "string") {
          return respond(
            { error: "Missing required OAuth CSRF state parameter" },
            { status: 400 }
          );
        }

        const stateRow = await db
          .prepare("SELECT * FROM oauth_states WHERE state = ?")
          .bind(body.state)
          .first();

        if (!stateRow) {
          return respond(
            { error: "Invalid or expired OAuth state parameter" },
            { status: 401 }
          );
        }

        await db
          .prepare("DELETE FROM oauth_states WHERE state = ?")
          .bind(body.state)
          .run();

        if (Date.now() - Number(stateRow.created_at) > OAUTH_STATE_TTL_MS) {
          return respond(
            { error: "OAuth state parameter has expired" },
            { status: 401 }
          );
        }

        if (
          stateRow.provider &&
          stateRow.provider !== "all" &&
          SUPPORTED_OAUTH_PROVIDERS.includes(stateRow.provider)
        ) {
          if (provider && provider !== stateRow.provider) {
            return respond(
              { error: "OAuth provider does not match issued state parameter" },
              { status: 400 }
            );
          }
          provider = stateRow.provider;
        }

        if (!SUPPORTED_OAUTH_PROVIDERS.includes(provider)) {
          return respond(
            {
              error: `Unsupported OAuth provider. Supported: ${SUPPORTED_OAUTH_PROVIDERS.join(", ")}`,
            },
            { status: 400 }
          );
        }

        let verifiedIdentity = null;
        if (body.code) {
          if (provider === "github") {
            verifiedIdentity = await exchangeGitHubCode(
              body.code,
              body.redirect_uri,
              env
            );
          } else if (provider === "google") {
            verifiedIdentity = await exchangeGoogleCode(
              body.code,
              body.redirect_uri,
              env
            );
          } else if (provider === "microsoft") {
            verifiedIdentity = await exchangeMicrosoftCode(
              body.code,
              body.redirect_uri,
              env
            );
          } else {
            return respond(
              { error: `Authorization code exchange is not supported for '${provider}'; provide a signed id_token` },
              { status: 400 }
            );
          }
        } else if (body.id_token) {
          verifiedIdentity = await verifyAndDecodeIdToken(
            body.id_token,
            provider,
            env
          );
        } else {
          return respond(
            { error: "OAuth linking requires an authorization code or signed OIDC id_token" },
            { status: 400 }
          );
        }

        const providerUserId = String(verifiedIdentity.provider_user_id || "").trim();
        const email = verifiedIdentity.email ? String(verifiedIdentity.email).trim() : null;
        const displayName = verifiedIdentity.display_name || null;

        if (!providerUserId) {
          return respond(
            { error: "Verified OAuth identity did not contain a subject ID" },
            { status: 401 }
          );
        }

        // Prevent hijacking an OAuth identity already linked to a different user
        const existingLink = await db
          .prepare(
            "SELECT username FROM user_oauth_accounts WHERE provider = ? AND provider_user_id = ?"
          )
          .bind(provider, providerUserId)
          .first();

        if (existingLink && existingLink.username !== user.username) {
          return respond(
            { error: `This ${provider} account is already linked to another user` },
            { status: 409 }
          );
        }

        if (email) {
          await db
            .prepare(
              "UPDATE users SET email = COALESCE(email, ?) WHERE username = ?"
            )
            .bind(email, user.username)
            .run();
        }

        await db
          .prepare(
            `INSERT INTO user_oauth_accounts (username, provider, provider_user_id, email, display_name)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(provider, provider_user_id) DO UPDATE SET
               email = COALESCE(excluded.email, user_oauth_accounts.email),
               display_name = COALESCE(excluded.display_name, user_oauth_accounts.display_name)`
          )
          .bind(user.username, provider, providerUserId, email, displayName)
          .run();

        const updatedAccounts = await getUserOAuthAccounts(db, user.username);
        return respond({
          success: true,
          oauth_accounts: updatedAccounts,
        });
      } catch (err) {
        return serverErrorResponse(err, "OAuth link", db);
      }
    }

    // =========================================================================
    // GET, PATCH, DELETE /api/admin/users - Admin User Approval & Management
    // =========================================================================
    if (
      url.pathname === "/api/admin/users" ||
      url.pathname.startsWith("/api/admin/users/")
    ) {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "admin"
      );
      if (errorResponse) return errorResponse;
      if (!isUserAdmin(user)) {
        return respond(
          { error: "Forbidden: Administrator privileges required" },
          { status: 403 }
        );
      }

      try {
        // 1. GET /api/admin/users - List all users & pending requests
        if (request.method === "GET") {
          const statusFilter = url.searchParams.get("status");
          if (statusFilter && !["pending", "approved", "rejected"].includes(statusFilter)) {
            return respond(
              { error: "Invalid status filter. Must be 'pending', 'approved', or 'rejected'" },
              { status: 400 }
            );
          }

          let query =
            "SELECT id, username, email, role, status, totp_secret, created_at FROM users";
          const params = [];
          if (statusFilter) {
            query += " WHERE status = ?";
            params.push(statusFilter);
          }
          query +=
            " ORDER BY CASE WHEN status = 'pending' THEN 0 WHEN status = 'approved' THEN 1 ELSE 2 END, created_at DESC";

          const [{ results: userRows }, { results: oauthRows }] = await db.batch([
            db.prepare(query).bind(...params),
            db.prepare(
              "SELECT id, username, provider, provider_user_id, email, display_name, created_at FROM user_oauth_accounts"
            ),
          ]);

          const oauthByUser = new Map();
          for (const row of oauthRows || []) {
            const list = oauthByUser.get(row.username) || [];
            list.push({
              id: row.id,
              provider: row.provider,
              provider_user_id: row.provider_user_id,
              email: row.email,
              display_name: row.display_name,
              created_at: row.created_at,
            });
            oauthByUser.set(row.username, list);
          }

          const formattedUsers = (userRows || []).map((u) => ({
            id: u.id,
            username: u.username,
            email: u.email || null,
            role: isUserAdmin(u) ? "admin" : u.role || "user",
            status: u.status || "approved",
            totp_enabled: Boolean(u.totp_secret),
            oauth_accounts: oauthByUser.get(u.username) || [],
            created_at: u.created_at,
          }));

          const pendingCount = formattedUsers.filter((u) => u.status === "pending").length;

          return respond({
            pending_count: pendingCount,
            total_count: formattedUsers.length,
            users: formattedUsers,
          });
        }

        // 2. PATCH /api/admin/users (or /api/admin/users/:username) - Approve / Reject / Update Role
        if (request.method === "PATCH" || request.method === "PUT") {
          const pathUsername = url.pathname.startsWith("/api/admin/users/")
            ? decodeURIComponent(url.pathname.slice("/api/admin/users/".length))
            : null;
          const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
          if (jsonErr) return jsonErr;

          const targetUsername = pathUsername || body.username;

          if (!targetUsername) {
            return respond(
              { error: "Missing required field: username" },
              { status: 400 }
            );
          }

          const existingUser = await db
            .prepare("SELECT * FROM users WHERE username = ?")
            .bind(targetUsername)
            .first();

          if (!existingUser) {
            return respond({ error: "User not found" }, { status: 404 });
          }

          const nextStatus = body.status || existingUser.status || "approved";
          if (!["pending", "approved", "rejected"].includes(nextStatus)) {
            return respond(
              { error: "Invalid status. Must be 'approved', 'pending', or 'rejected'" },
              { status: 400 }
            );
          }

          const nextRole = body.role || existingUser.role || "user";
          if (!["admin", "user"].includes(nextRole)) {
            return respond(
              { error: "Invalid role. Must be 'admin' or 'user'" },
              { status: 400 }
            );
          }

          // Clear session_token and user_sessions if account is rejected or moved back to pending
          const nextSessionToken =
            nextStatus === "approved" ? existingUser.session_token : null;

          const updateBatch = [
            db
              .prepare(
                "UPDATE users SET status = ?, role = ?, session_token = ?, failed_login_attempts = 0, locked_until = NULL WHERE username = ?"
              )
              .bind(nextStatus, nextRole, nextSessionToken, targetUsername),
          ];
          if (nextStatus !== "approved") {
            updateBatch.push(
              db
                .prepare("DELETE FROM user_sessions WHERE username = ?")
                .bind(targetUsername)
            );
          }
          await db.batch(updateBatch);

          let finalUsername = targetUsername;
          if (body.new_username && String(body.new_username).trim() !== targetUsername) {
            const renameResult = await renameUsernameInDb(
              db,
              targetUsername,
              body.new_username
            );
            if (renameResult.error) {
              return respond(
                { error: renameResult.error },
                { status: renameResult.status || 400 }
              );
            }
            finalUsername = renameResult.username;
            ctx.waitUntil(
              invalidateVisitCaches(cache, url.origin, [targetUsername, finalUsername])
            );
          }

          return respond({
            success: true,
            old_username: targetUsername,
            username: finalUsername,
            status: nextStatus,
            role: nextRole,
          });
        }

        // 3. DELETE /api/admin/users (or /api/admin/users/:username) - Remove a user
        if (request.method === "DELETE") {
          const pathUsername = url.pathname.startsWith("/api/admin/users/")
            ? decodeURIComponent(url.pathname.slice("/api/admin/users/".length))
            : null;
          const { data: body, errorResponse: jsonErr } = await parseJsonBody(
            request,
            db,
            { optional: true }
          );
          if (jsonErr) return jsonErr;

          const targetUsername =
            pathUsername || url.searchParams.get("username") || body.username;

          if (!targetUsername) {
            return respond(
              { error: "Missing required field: username" },
              { status: 400 }
            );
          }

          if (user.username && targetUsername.toLowerCase() === user.username.toLowerCase()) {
            return respond(
              { error: "You cannot delete your own active admin account" },
              { status: 400 }
            );
          }

          const batchResults = await db.batch([
            db.prepare("DELETE FROM user_sessions WHERE username = ?").bind(targetUsername),
            db.prepare("DELETE FROM user_api_keys WHERE username = ?").bind(targetUsername),
            db.prepare("DELETE FROM user_oauth_accounts WHERE username = ?").bind(targetUsername),
            db.prepare("DELETE FROM user_passkeys WHERE username = ?").bind(targetUsername),
            db.prepare("DELETE FROM airport_visits WHERE username = ?").bind(targetUsername),
            db.prepare("DELETE FROM users WHERE username = ?").bind(targetUsername),
          ]);

          const userDeleteRes = batchResults[batchResults.length - 1];
          if ((userDeleteRes?.meta?.changes || 0) === 0) {
            return respond({ error: "User not found" }, { status: 404 });
          }

          ctx.waitUntil(invalidateVisitCaches(cache, url.origin, [targetUsername]));

          return respond({
            success: true,
            deleted: targetUsername,
          });
        }
      } catch (err) {
        return serverErrorResponse(err, "Admin users", db);
      }
    }

    // =========================================================================
    // PATCH /api/user/username (or PATCH /api/user) - Edit current user's username (Protected)
    // =========================================================================
    if (
      (request.method === "PATCH" || request.method === "PUT") &&
      (url.pathname === "/api/user/username" || url.pathname === "/api/user")
    ) {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to edit your username" },
          { status: 400 }
        );
      }

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const requestedUsername = body.new_username || body.username;

        const renameResult = await renameUsernameInDb(
          db,
          user.username,
          requestedUsername
        );
        if (renameResult.error) {
          return respond(
            { error: renameResult.error },
            { status: renameResult.status || 400 }
          );
        }

        if (renameResult.changed) {
          ctx.waitUntil(
            invalidateVisitCaches(cache, url.origin, [
              user.username,
              renameResult.username,
            ])
          );
        }

        return respond({
          success: true,
          old_username: user.username,
          username: renameResult.username,
        });
      } catch (err) {
        return serverErrorResponse(err, "PATCH /api/user/username", db);
      }
    }

    // =========================================================================
    // PATCH or POST /api/user/password - Change or set password with PBKDF2-SHA256 (Protected)
    // =========================================================================
    if (
      (request.method === "PATCH" ||
        request.method === "PUT" ||
        request.method === "POST") &&
      url.pathname === "/api/user/password"
    ) {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to change your password" },
          { status: 400 }
        );
      }

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const currentPassword = body.current_password || "";
        const newPassword = String(body.new_password || body.password || "");

        if (newPassword.length < 8 || newPassword.length > MAX_PASSWORD_LENGTH) {
          return respond(
            {
              error: `New password must be between 8 and ${MAX_PASSWORD_LENGTH} characters long`,
            },
            { status: 400 }
          );
        }

        const userRow = await db
          .prepare("SELECT * FROM users WHERE username = ?")
          .bind(user.username)
          .first();

        if (!userRow) {
          return respond({ error: "User not found" }, { status: 404 });
        }

        // If user already has a password set, verify current_password before changing
        if (userRow.password && String(userRow.password).length > 0) {
          if (!currentPassword) {
            return respond(
              { error: "Current password is required to change your password" },
              { status: 400 }
            );
          }
          const validCurrent = await verifyUserPassword(
            db,
            userRow,
            currentPassword
          );
          if (!validCurrent) {
            return respond(
              { error: "Current password is incorrect" },
              { status: 401 }
            );
          }
        }

        const newPasswordHash = await hashPassword(newPassword);
        await db
          .prepare("UPDATE users SET password = ? WHERE username = ?")
          .bind(newPasswordHash, user.username)
          .run();

        // Optionally revoke all other sessions if revoke_other_sessions is requested
        if (body.revoke_other_sessions && user.currentSessionToken) {
          await db
            .prepare(
              "DELETE FROM user_sessions WHERE username = ? AND token != ?"
            )
            .bind(user.username, user.currentSessionToken)
            .run();
        }

        return respond({
          success: true,
          has_password: true,
          message: "Password updated and hashed with PBKDF2-SHA256.",
        });
      } catch (err) {
        return serverErrorResponse(err, "PATCH /api/user/password", db);
      }
    }

    // =========================================================================
    // GET & DELETE /api/sessions - Multi-Device Active Sessions Manager (Protected)
    // =========================================================================
    if (
      (request.method === "GET" || request.method === "DELETE") &&
      (url.pathname === "/api/sessions" || url.pathname.startsWith("/api/sessions/"))
    ) {
      const requiredScope = request.method === "GET" ? "account:read" : "account:write";
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        requiredScope
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond({ sessions: [] });
      }

      try {
        const nowMs = Date.now();

        if (request.method === "GET") {
          await db
            .prepare("DELETE FROM user_sessions WHERE expires_at < ?")
            .bind(nowMs)
            .run();

          const { results } = await db
            .prepare(
              "SELECT id, token, user_agent, ip_address, created_at, last_used_at, expires_at FROM user_sessions WHERE username = ? ORDER BY last_used_at DESC, id DESC"
            )
            .bind(user.username)
            .all();

          const sessions = (results || []).map((s) => ({
            id: s.id,
            user_agent: s.user_agent || "Browser",
            ip_address: s.ip_address || null,
            created_at: s.created_at,
            last_used_at: s.last_used_at,
            expires_at: s.expires_at,
            is_current: Boolean(
              user.currentSessionToken && s.token === user.currentSessionToken
            ),
          }));

          return respond({
            username: user.username,
            sessions,
          });
        }

        if (request.method === "DELETE") {
          const pathId = url.pathname.startsWith("/api/sessions/")
            ? url.pathname.slice("/api/sessions/".length)
            : null;
          const { data: body, errorResponse: jsonErr } = await parseJsonBody(
            request,
            db,
            { optional: true }
          );
          if (jsonErr) return jsonErr;

          const allOthers =
            url.searchParams.get("all_others") === "true" ||
            body.all_others === true;
          const sessionId = pathId || url.searchParams.get("id") || body.id;

          if (allOthers) {
            if (user.currentSessionToken) {
              await db
                .prepare(
                  "DELETE FROM user_sessions WHERE username = ? AND token != ?"
                )
                .bind(user.username, user.currentSessionToken)
                .run();
            } else {
              await db
                .prepare("DELETE FROM user_sessions WHERE username = ?")
                .bind(user.username)
                .run();
            }
            return respond({
              success: true,
              revoked: "all_others",
            });
          }

          const numericId = Number(sessionId);
          if (!sessionId || !Number.isInteger(numericId) || numericId <= 0) {
            return respond(
              { error: "Specify a valid session id or all_others=true to revoke" },
              { status: 400 }
            );
          }

          await db
            .prepare("DELETE FROM user_sessions WHERE username = ? AND id = ?")
            .bind(user.username, numericId)
            .run();

          return respond({
            success: true,
            revoked_id: numericId,
          });
        }
      } catch (err) {
        return serverErrorResponse(err, "Sessions", db);
      }
    }

    // =========================================================================
    // GET, POST & DELETE /api/api-keys - Personal Access Tokens / API Keys (Protected)
    // =========================================================================
    if (
      (request.method === "GET" ||
        request.method === "POST" ||
        request.method === "DELETE") &&
      (url.pathname === "/api/api-keys" || url.pathname.startsWith("/api/api-keys/"))
    ) {
      const requiredScope = request.method === "GET" ? "account:read" : "account:write";
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        requiredScope
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to manage API keys" },
          { status: 400 }
        );
      }

      try {
        const nowMs = Date.now();

        if (request.method === "GET") {
          const { results } = await db
            .prepare(
              "SELECT id, label, key_prefix, scopes, created_at, last_used_at, expires_at FROM user_api_keys WHERE username = ? ORDER BY id DESC"
            )
            .bind(user.username)
            .all();

          const apiKeys = (results || []).map((k) => ({
            id: k.id,
            label: k.label,
            key_prefix: k.key_prefix,
            scopes: parseApiKeyScopes(k.scopes),
            created_at: k.created_at,
            last_used_at: k.last_used_at || null,
            expires_at: k.expires_at || null,
            expired: Boolean(k.expires_at && Number(k.expires_at) < nowMs),
          }));

          return respond({
            username: user.username,
            api_keys: apiKeys,
          });
        }

        if (request.method === "POST") {
          const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
          if (jsonErr) return jsonErr;

          const label = String(body.label || "Personal Access Token").trim();
          if (!label || label.length > MAX_LABEL_LENGTH) {
            return respond(
              { error: `API key label must be between 1 and ${MAX_LABEL_LENGTH} characters` },
              { status: 400 }
            );
          }

          let requestedScopes = [...DEFAULT_API_KEY_SCOPES];
          if (body.scopes !== undefined) {
            const rawList = Array.isArray(body.scopes)
              ? body.scopes
              : String(body.scopes).split(",");
            const normalized = [
              ...new Set(rawList.map((s) => String(s || "").trim().toLowerCase()).filter(Boolean)),
            ];
            if (
              normalized.length === 0 ||
              normalized.some((s) => !VALID_API_KEY_SCOPES.includes(s))
            ) {
              return respond(
                {
                  error: `Invalid API key scopes. Allowed scopes: ${VALID_API_KEY_SCOPES.join(", ")}`,
                },
                { status: 400 }
              );
            }
            if (normalized.includes("admin") && !isUserAdmin(user)) {
              return respond(
                { error: "Forbidden: Only administrators can create API keys with 'admin' scope" },
                { status: 403 }
              );
            }
            requestedScopes = normalized;
          }

          const expiresInDays =
            body.expires_in_days != null ? parseInt(body.expires_in_days, 10) : null;
          if (
            body.expires_in_days != null &&
            (!Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > 3650)
          ) {
            return respond(
              { error: "expires_in_days must be between 1 and 3650" },
              { status: 400 }
            );
          }
          const expiresAt = expiresInDays
            ? nowMs + expiresInDays * 24 * 60 * 60 * 1000
            : null;

          const rawKey = `atk_${bytesToBase64Url(
            crypto.getRandomValues(new Uint8Array(32))
          )}`;
          const keyPrefix = `${rawKey.slice(0, 12)}...`;
          const keyHash = await sha256Hex(rawKey);
          const scopesStr = requestedScopes.join(",");

          const info = await db
            .prepare(
              `INSERT INTO user_api_keys (username, label, key_prefix, key_hash, scopes, expires_at)
               VALUES (?, ?, ?, ?, ?, ?)`
            )
            .bind(user.username, label, keyPrefix, keyHash, scopesStr, expiresAt)
            .run();

          return respond(
            {
              success: true,
              api_key: rawKey,
              key: {
                id: info.meta?.last_row_id || null,
                label,
                key_prefix: keyPrefix,
                scopes: requestedScopes,
                expires_at: expiresAt,
              },
              message:
                "Copy this API key now. For security, only its SHA-256 hash is stored and it cannot be viewed again.",
            },
            { status: 201 }
          );
        }

        if (request.method === "DELETE") {
          const pathId = url.pathname.startsWith("/api/api-keys/")
            ? url.pathname.slice("/api/api-keys/".length)
            : null;
          const { data: body, errorResponse: jsonErr } = await parseJsonBody(
            request,
            db,
            { optional: true }
          );
          if (jsonErr) return jsonErr;

          const keyId = pathId || url.searchParams.get("id") || body.id;
          const numericId = Number(keyId);

          if (!keyId || !Number.isInteger(numericId) || numericId <= 0) {
            return respond(
              { error: "Missing or invalid required field: id" },
              { status: 400 }
            );
          }

          await db
            .prepare("DELETE FROM user_api_keys WHERE username = ? AND id = ?")
            .bind(user.username, numericId)
            .run();

          return respond({
            success: true,
            revoked_id: numericId,
          });
        }
      } catch (err) {
        return serverErrorResponse(err, "API keys", db);
      }
    }

    // =========================================================================
    // POST /api/logout - Clear active session token
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/logout") {
      try {
        const authHeader = request.headers.get("Authorization");
        if (authHeader && authHeader.startsWith("Bearer ")) {
          const token = authHeader.slice("Bearer ".length).trim();
          if (token && !token.startsWith("atk_")) {
            await db.batch([
              db.prepare("DELETE FROM user_sessions WHERE token = ?").bind(token),
              db
                .prepare("UPDATE users SET session_token = NULL WHERE session_token = ?")
                .bind(token),
            ]);
          }
        }
        return respond({ success: true });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/logout", db);
      }
    }

    // =========================================================================
    // GET /api/2fa/status - Check enabled 2FA methods & passkeys for current user (Protected)
    // =========================================================================
    if (request.method === "GET" && url.pathname === "/api/2fa/status") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:read"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond({ totp_enabled: false, webauthn_enabled: false, passkeys: [] });
      }

      try {
        const [passkeys, oauthAccounts] = await Promise.all([
          getUserPasskeys(db, user.username),
          getUserOAuthAccounts(db, user.username),
        ]);
        const adminFlag = isUserAdmin(user);

        return respond({
          username: user.username,
          role: adminFlag ? "admin" : user.role || "user",
          is_admin: adminFlag,
          status: user.status || "approved",
          has_password: Boolean(user.password),
          totp_enabled: Boolean(user.totp_secret),
          webauthn_enabled: passkeys.length > 0,
          passkey_count: passkeys.length,
          passkeys: passkeys.map((k, idx) => ({
            id: k.id,
            credential_id: k.credential_id,
            label: k.label || `Security Key #${idx + 1}`,
            created_at: k.created_at,
          })),
          oauth_accounts: oauthAccounts,
        });
      } catch (err) {
        return serverErrorResponse(err, "GET /api/2fa/status", db);
      }
    }

    // =========================================================================
    // POST /api/2fa/totp/setup - Generate pending Base32 TOTP secret (Protected)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/2fa/totp/setup") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to set up 2FA" },
          { status: 400 }
        );
      }

      try {
        const secret = generateBase32Secret(20);
        await db
          .prepare("UPDATE users SET totp_pending_secret = ? WHERE username = ?")
          .bind(secret, user.username)
          .run();

        const otpauthUrl = `otpauth://totp/AirportTracker:${encodeURIComponent(
          user.username
        )}?secret=${secret}&issuer=AirportTracker`;

        return respond({
          success: true,
          secret,
          otpauth_url: otpauthUrl,
          pending_verification: true,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/2fa/totp/setup", db);
      }
    }

    // =========================================================================
    // POST /api/2fa/totp/verify - Verify 6-digit code & activate TOTP 2FA (Protected)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/2fa/totp/verify") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to verify 2FA" },
          { status: 400 }
        );
      }

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const code = body.code || body.totp_code;
        if (!code) {
          return respond(
            { error: "Please enter the 6-digit code from your Authenticator app" },
            { status: 400 }
          );
        }

        const record = await db
          .prepare(
            "SELECT totp_pending_secret, totp_secret FROM users WHERE username = ?"
          )
          .bind(user.username)
          .first();

        const candidateSecret =
          (record && record.totp_pending_secret) || (record && record.totp_secret);
        if (!candidateSecret) {
          return respond(
            { error: "No pending Authenticator setup found. Click Setup first." },
            { status: 400 }
          );
        }

        const isValid = await verifyTotp(candidateSecret, code);
        if (!isValid) {
          return respond(
            { error: "Invalid 6-digit code. Check your Authenticator app and try again." },
            { status: 400 }
          );
        }

        await db
          .prepare(
            "UPDATE users SET totp_secret = ?, totp_pending_secret = NULL WHERE username = ?"
          )
          .bind(candidateSecret, user.username)
          .run();

        return respond({
          success: true,
          totp_enabled: true,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/2fa/totp/verify", db);
      }
    }

    // =========================================================================
    // DELETE /api/2fa/totp, DELETE /api/webauthn, DELETE /api/2fa - Remove 2FA (Protected)
    // =========================================================================
    if (
      (request.method === "DELETE" &&
        (url.pathname === "/api/2fa/totp" ||
          url.pathname === "/api/2fa/webauthn" ||
          url.pathname === "/api/webauthn" ||
          url.pathname === "/api/2fa")) ||
      (request.method === "POST" && url.pathname === "/api/2fa/totp/disable")
    ) {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to manage 2FA" },
          { status: 400 }
        );
      }

      const { data: bodyData, errorResponse: jsonErr } = await parseJsonBody(
        request,
        db,
        { optional: true }
      );
      if (jsonErr) return jsonErr;

      try {
        let targetType = "all";

        if (url.pathname === "/api/2fa/totp" || url.pathname === "/api/2fa/totp/disable") {
          targetType = "totp";
        } else if (url.pathname === "/api/2fa/webauthn" || url.pathname === "/api/webauthn") {
          targetType = "webauthn";
        } else if (bodyData && bodyData.type) {
          targetType = String(bodyData.type).toLowerCase();
        }

        if (!["totp", "webauthn", "all"].includes(targetType)) {
          return respond(
            { error: "Invalid 2FA target type. Must be 'totp', 'webauthn', or 'all'" },
            { status: 400 }
          );
        }

        if (targetType === "totp") {
          await db
            .prepare(
              "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL WHERE username = ?"
            )
            .bind(user.username)
            .run();
        } else if (targetType === "webauthn") {
          const credentialIdToDelete =
            url.searchParams.get("credential_id") ||
            (bodyData && bodyData.credential_id) ||
            null;
          if (credentialIdToDelete) {
            await db
              .prepare(
                "DELETE FROM user_passkeys WHERE username = ? AND credential_id = ?"
              )
              .bind(user.username, credentialIdToDelete)
              .run();
          } else {
            await db.batch([
              db.prepare("DELETE FROM user_passkeys WHERE username = ?").bind(user.username),
              db
                .prepare("UPDATE users SET webauthn_challenge = NULL WHERE username = ?")
                .bind(user.username),
            ]);
          }
        } else {
          await db.batch([
            db.prepare("DELETE FROM user_passkeys WHERE username = ?").bind(user.username),
            db
              .prepare(
                "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, webauthn_challenge = NULL WHERE username = ?"
              )
              .bind(user.username),
          ]);
        }

        return respond({
          success: true,
          disabled: targetType,
        });
      } catch (err) {
        return serverErrorResponse(err, "Disable 2FA", db);
      }
    }

    // =========================================================================
    // POST /api/webauthn/register-options - Start YubiKey / Passkey enrollment (Protected)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/webauthn/register-options") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to register a security key" },
          { status: 400 }
        );
      }

      try {
        const challenge = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
        await db
          .prepare("UPDATE users SET webauthn_challenge = ? WHERE username = ?")
          .bind(challenge, user.username)
          .run();

        const existingKeys = await getUserPasskeys(db, user.username);

        return respond({
          challenge,
          rpId: getRpId(request, url),
          pubKeyCredParams: [
            { alg: -7, type: "public-key" },
            { alg: -257, type: "public-key" },
          ],
          excludeCredentials: existingKeys.map((k) => ({
            id: k.credential_id,
            type: "public-key",
          })),
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/webauthn/register-options", db);
      }
    }

    // =========================================================================
    // PATCH /api/webauthn/edit-options - Edit label for a registered YubiKey / Passkey (Protected)
    // =========================================================================
    if (request.method === "PATCH" && url.pathname === "/api/webauthn/edit-options") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to edit a security key" },
          { status: 400 }
        );
      }

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const credentialId = String(body.credential_id || "").trim();
        const label = String(body.label || "").trim();
        if (!credentialId || !label) {
          return respond(
            { error: "Missing required fields: credential_id and label" },
            { status: 400 }
          );
        }
        if (label.length > MAX_LABEL_LENGTH) {
          return respond(
            { error: `Security key label must not exceed ${MAX_LABEL_LENGTH} characters` },
            { status: 400 }
          );
        }

        const result = await db
          .prepare(
            "UPDATE user_passkeys SET label = ? WHERE username = ? AND credential_id = ?"
          )
          .bind(label, user.username, credentialId)
          .run();

        if ((result.meta?.changes ?? result.changes ?? 0) === 0) {
          return respond(
            { error: "No matching security key found for this user" },
            { status: 404 }
          );
        }

        return respond({
          success: true,
          updated: { credential_id: credentialId, label },
        });
      } catch (err) {
        return serverErrorResponse(err, "PATCH /api/webauthn/edit-options", db);
      }
    }

    // =========================================================================
    // POST /api/webauthn/register-verify - Verify ceremony & save YubiKey public_key (Protected)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/webauthn/register-verify") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "account:write"
      );
      if (errorResponse) return errorResponse;
      if (!user.username) {
        return respond(
          { error: "Please sign in with a user account to register a security key" },
          { status: 400 }
        );
      }

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const credentialId = String(body.credential_id || "").trim();
        const publicKey = String(body.public_key || "").trim();
        const clientDataJson = body.client_data_json || body.clientDataJSON || "";
        const rawLabel = body.label ? String(body.label).trim() : "";

        if (!credentialId || !publicKey || !clientDataJson) {
          return respond(
            {
              error:
                "Missing required fields: credential_id, public_key, and client_data_json",
            },
            { status: 400 }
          );
        }

        if (rawLabel.length > MAX_LABEL_LENGTH) {
          return respond(
            { error: `Security key label must not exceed ${MAX_LABEL_LENGTH} characters` },
            { status: 400 }
          );
        }

        const userRecord = await db
          .prepare("SELECT webauthn_challenge FROM users WHERE username = ?")
          .bind(user.username)
          .first();

        const expectedChallenge = userRecord?.webauthn_challenge;
        if (!expectedChallenge) {
          return respond(
            { error: "No active WebAuthn registration challenge found. Request options first." },
            { status: 400 }
          );
        }

        // Always consume the one-time registration challenge
        await db
          .prepare("UPDATE users SET webauthn_challenge = NULL WHERE username = ?")
          .bind(user.username)
          .run();

        let clientData;
        try {
          const clientDataBytes = base64UrlToBytes(clientDataJson);
          clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
        } catch {
          return respond({ error: "Invalid client_data_json encoding" }, { status: 400 });
        }

        if (clientData.type !== "webauthn.create") {
          return respond({ error: "Invalid WebAuthn ceremony type" }, { status: 400 });
        }

        if (clientData.challenge !== expectedChallenge) {
          return respond({ error: "WebAuthn challenge mismatch" }, { status: 401 });
        }

        const expectedRpId = getRpId(request, url);
        if (!isValidWebAuthnOrigin(clientData.origin, expectedRpId)) {
          return respond({ error: "WebAuthn origin mismatch" }, { status: 401 });
        }

        let initialSignCount = 0;
        const rawAuthData = body.authenticator_data || body.authenticatorData || null;
        if (rawAuthData) {
          const authCheck = await verifyAuthenticatorData(
            base64UrlToBytes(rawAuthData),
            expectedRpId
          );
          if (!authCheck.ok) {
            return respond({ error: authCheck.error }, { status: 401 });
          }
          initialSignCount = authCheck.signCount;
        }

        const validSpki = await validateWebAuthnPublicKey(publicKey);
        if (!validSpki) {
          return respond(
            { error: "Invalid SPKI public_key (must be ES256 or RS256)" },
            { status: 400 }
          );
        }

        // Prevent overwriting an already-registered credential_id
        const existingCred = await db
          .prepare("SELECT username FROM user_passkeys WHERE credential_id = ?")
          .bind(credentialId)
          .first();
        if (existingCred) {
          return respond(
            { error: "This security key credential is already registered" },
            { status: 409 }
          );
        }

        const existingKeys = await getUserPasskeys(db, user.username);
        const keyLabel = rawLabel || `Security Key #${existingKeys.length + 1}`;

        await db
          .prepare(
            `INSERT INTO user_passkeys (username, credential_id, public_key, label, sign_count)
             VALUES (?, ?, ?, ?, ?)`
          )
          .bind(user.username, credentialId, publicKey, keyLabel, initialSignCount)
          .run();

        const updatedKeys = await getUserPasskeys(db, user.username);

        return respond({
          success: true,
          passkey_count: updatedKeys.length,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/webauthn/register-verify", db);
      }
    }

    // =========================================================================
    // POST /api/webauthn/login-options - Issue challenge for YubiKey / Passkey sign-in
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/webauthn/login-options") {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        "webauthn-options",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const { username, password } = body;
        if (!username) {
          return respond({ error: "Username is required" }, { status: 400 });
        }

        const user = await db
          .prepare("SELECT * FROM users WHERE username = ?")
          .bind(String(username).trim())
          .first();

        if (!user) {
          return respond(
            { error: "No YubiKey or security key registered for this user" },
            { status: 400 }
          );
        }

        const lockoutResponse = checkAccountLockout(user, db);
        if (lockoutResponse) return lockoutResponse;

        const passkeys = await getUserPasskeys(db, user.username);
        if (passkeys.length === 0) {
          return respond(
            { error: "No YubiKey or security key registered for this user" },
            { status: 400 }
          );
        }

        // If password was also supplied by the user, verify it matches (supporting PBKDF2 hash & legacy plaintext)
        if (password !== undefined && password !== "") {
          const validPw = await verifyUserPassword(db, user, password);
          if (!validPw) {
            await recordFailedLoginAttempt(db, user);
            return respond({ error: "Invalid username or password" }, { status: 401 });
          }
        }

        const challenge = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
        await db
          .prepare("UPDATE users SET webauthn_challenge = ? WHERE username = ?")
          .bind(challenge, user.username)
          .run();

        return respond({
          challenge,
          rpId: getRpId(request, url),
          allowCredentials: passkeys.map((k) => ({
            id: k.credential_id,
            type: "public-key",
            transports: ["usb", "nfc", "ble", "internal", "hybrid"],
          })),
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/webauthn/login-options", db);
      }
    }

    // =========================================================================
    // POST /api/webauthn/login-verify - Verify YubiKey / Passkey signature & issue session token
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/webauthn/login-verify") {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.AUTH_RATE_LIMITER,
        "webauthn-verify",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const {
          username,
          credential_id,
          authenticator_data,
          client_data_json,
          signature,
        } = body;

        if (
          !username ||
          !credential_id ||
          !authenticator_data ||
          !client_data_json ||
          !signature
        ) {
          return respond(
            { error: "Missing required WebAuthn assertion fields" },
            { status: 400 }
          );
        }

        const user = await db
          .prepare("SELECT * FROM users WHERE username = ?")
          .bind(String(username).trim())
          .first();

        if (!user) {
          return respond(
            { error: "Invalid security key login state" },
            { status: 401 }
          );
        }

        // Check brute-force lockout BEFORE performing crypto verification
        const lockoutResponse = checkAccountLockout(user, db);
        if (lockoutResponse) return lockoutResponse;

        const expectedChallenge = user.webauthn_challenge;
        if (!expectedChallenge) {
          return respond(
            { error: "Invalid security key login state" },
            { status: 401 }
          );
        }

        // Consume single-use challenge immediately to prevent assertion replay
        await db
          .prepare("UPDATE users SET webauthn_challenge = NULL WHERE username = ?")
          .bind(user.username)
          .run();

        const passkeys = await getUserPasskeys(db, user.username);
        const matchedKey = passkeys.find((k) => k.credential_id === credential_id);
        if (!matchedKey || !matchedKey.public_key) {
          await recordFailedLoginAttempt(db, user);
          return respond(
            { error: "Unrecognized security key or passkey for this user" },
            { status: 401 }
          );
        }

        let clientDataBytes;
        let clientData;
        let authDataBytes;
        let spkiBytes;
        let sigBytes;
        try {
          clientDataBytes = base64UrlToBytes(client_data_json);
          clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
          authDataBytes = base64UrlToBytes(authenticator_data);
          spkiBytes = base64UrlToBytes(matchedKey.public_key);
          sigBytes = base64UrlToBytes(signature);
        } catch {
          return respond({ error: "Malformed WebAuthn assertion payload" }, { status: 400 });
        }

        if (clientData.type !== "webauthn.get") {
          return respond({ error: "Invalid WebAuthn assertion type" }, { status: 401 });
        }

        if (clientData.challenge !== expectedChallenge) {
          await recordFailedLoginAttempt(db, user);
          return respond({ error: "Challenge mismatch" }, { status: 401 });
        }

        const expectedRpId = getRpId(request, url);
        if (!isValidWebAuthnOrigin(clientData.origin, expectedRpId)) {
          await recordFailedLoginAttempt(db, user);
          return respond({ error: "WebAuthn origin mismatch" }, { status: 401 });
        }

        const authCheck = await verifyAuthenticatorData(authDataBytes, expectedRpId);
        if (!authCheck.ok) {
          await recordFailedLoginAttempt(db, user);
          return respond({ error: authCheck.error }, { status: 401 });
        }

        const storedSignCount = Number(matchedKey.sign_count || 0);
        if (storedSignCount > 0 && authCheck.signCount <= storedSignCount) {
          await recordFailedLoginAttempt(db, user);
          return respond(
            { error: "Security key signature counter anomaly detected" },
            { status: 401 }
          );
        }

        const clientDataHash = new Uint8Array(
          await crypto.subtle.digest("SHA-256", clientDataBytes)
        );
        const signedData = new Uint8Array(authDataBytes.length + clientDataHash.length);
        signedData.set(authDataBytes, 0);
        signedData.set(clientDataHash, authDataBytes.length);

        let isValid = false;

        try {
          // 1. Try ES256 (ECDSA P-256, alg: -7)
          const ecKey = await crypto.subtle.importKey(
            "spki",
            spkiBytes,
            { name: "ECDSA", namedCurve: "P-256" },
            false,
            ["verify"]
          );
          isValid = await crypto.subtle.verify(
            { name: "ECDSA", hash: "SHA-256" },
            ecKey,
            derToP1363Signature(sigBytes),
            signedData
          );
        } catch {
          // 2. Fallback to RS256 (RSASSA-PKCS1-v1_5 SHA-256, alg: -257)
          const rsaKey = await crypto.subtle.importKey(
            "spki",
            spkiBytes,
            { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
            false,
            ["verify"]
          );
          isValid = await crypto.subtle.verify(
            { name: "RSASSA-PKCS1-v1_5" },
            rsaKey,
            sigBytes,
            signedData
          );
        }

        if (!isValid) {
          await recordFailedLoginAttempt(db, user);
          return respond(
            { error: "Security key signature verification failed" },
            { status: 401 }
          );
        }

        const accountStatus = user.status || "approved";
        if (accountStatus !== "approved") {
          return respond(
            {
              error:
                accountStatus === "pending"
                  ? "Your account is awaiting admin approval before you can sign in."
                  : "Your account request was not approved.",
              status: accountStatus,
              pending_approval: accountStatus === "pending",
            },
            { status: 403 }
          );
        }

        if (authCheck.signCount > storedSignCount) {
          await db
            .prepare("UPDATE user_passkeys SET sign_count = ? WHERE id = ?")
            .bind(authCheck.signCount, matchedKey.id)
            .run();
        }

        await clearFailedLoginAttempts(db, user.username);
        const session = await createUserSession(db, request, user.username);

        const adminFlag = isUserAdmin(user);
        return respond({
          success: true,
          token: session.token,
          expires_at: session.expires_at,
          username: user.username,
          role: adminFlag ? "admin" : user.role || "user",
          is_admin: adminFlag,
          status: accountStatus,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/webauthn/login-verify", db);
      }
    }

    // =========================================================================
    // GET /api/visits - Public read access (with airport metadata join & keyset pagination)
    // =========================================================================
    if (request.method === "GET" && url.pathname === "/api/visits") {
      try {
        const cacheKey = buildVersionedCacheKey(url, "visits");
        const cached = await cache.match(cacheKey);
        if (cached) return cached;

        const username = url.searchParams.get("username");
        const limitParam = parseInt(url.searchParams.get("limit") || "100", 10);
        const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 500) : 100;
        const rawBefore = url.searchParams.get("before");
        const rawBeforeId = url.searchParams.get("before_id");

        let beforeDate = null;
        let beforeId = null;

        if (rawBefore) {
          const colonIdx = rawBefore.indexOf(":");
          if (colonIdx !== -1) {
            beforeDate = rawBefore.slice(0, colonIdx).trim();
            const parsedCursorId = Number(rawBefore.slice(colonIdx + 1).trim());
            if (!Number.isInteger(parsedCursorId) || parsedCursorId <= 0) {
              return respond(
                { error: "Invalid cursor format for 'before'. Expected YYYY-MM-DD or YYYY-MM-DD:<id>" },
                { status: 400 }
              );
            }
            beforeId = parsedCursorId;
          } else {
            beforeDate = rawBefore.trim();
          }

          if (!isValidIsoDate(beforeDate)) {
            return respond(
              { error: "Invalid 'before' date parameter. Expected ISO format YYYY-MM-DD" },
              { status: 400 }
            );
          }
        }

        if (rawBeforeId != null && rawBeforeId !== "") {
          const parsedBeforeId = Number(rawBeforeId);
          if (!Number.isInteger(parsedBeforeId) || parsedBeforeId <= 0) {
            return respond(
              { error: "Invalid 'before_id' parameter. Must be a positive integer" },
              { status: 400 }
            );
          }
          beforeId = parsedBeforeId;
        }

        const conditions = [];
        const params = [];

        if (username) {
          conditions.push("v.username = ?");
          params.push(username);
        }
        if (beforeDate && beforeId != null) {
          conditions.push("(v.visit_date < ? OR (v.visit_date = ? AND v.id < ?))");
          params.push(beforeDate, beforeDate, beforeId);
        } else if (beforeDate) {
          conditions.push("v.visit_date < ?");
          params.push(beforeDate);
        }
        const whereClause = conditions.length > 0 ? ` WHERE ${conditions.join(" AND ")}` : "";
        params.push(limit);

        const query = `
          SELECT
            v.id,
            v.iata_code,
            COALESCE(v.airport_name, a.name) AS airport_name,
            v.visit_date,
            v.username,
            v.notes,
            v.origin_iata,
            COALESCE(v.destination_iata, v.iata_code) AS destination_iata,
            v.flight_number,
            v.distance_km,
            a.city,
            a.country,
            a.latitude,
            a.longitude
          FROM airport_visits v
          LEFT JOIN airports a ON v.iata_code = a.iata_code
          ${whereClause}
          ORDER BY v.visit_date DESC, v.id DESC
          LIMIT ?
        `;
        const { results } = await db.prepare(query).bind(...params).all();
        const rows = results || [];
        const lastRow = rows.length === limit ? rows[rows.length - 1] : null;
        const extraHeaders =
          lastRow && lastRow.visit_date && lastRow.id != null
            ? { "x-next-cursor": `${lastRow.visit_date}:${lastRow.id}` }
            : {};

        const response = Response.json(rows, { headers: cacheHeaders(extraHeaders) });
        ctx.waitUntil(cache.put(cacheKey, response.clone()));
        return response;
      } catch (err) {
        return serverErrorResponse(err, "GET /api/visits", db);
      }
    }

    // =========================================================================
    // GET /api/visits/airports - Public read access (visited airports list)
    // =========================================================================
    if (request.method === "GET" && url.pathname === "/api/visits/airports") {
      try {
        const cacheKey = buildVersionedCacheKey(url, "visits");
        const cached = await cache.match(cacheKey);
        if (cached) return cached;

        const username = url.searchParams.get("username");
        const distinct = url.searchParams.get("distinct") === "true";

        let query = distinct
          ? "SELECT iata_code, MAX(visit_date) AS last_visit_date, COUNT(*) AS visit_count FROM airport_visits"
          : "SELECT iata_code FROM airport_visits";
        const params = [];

        if (username) {
          query += " WHERE username = ?";
          params.push(username);
        }

        if (distinct) {
          query += " GROUP BY iata_code ORDER BY last_visit_date DESC";
        } else {
          query += " ORDER BY visit_date DESC, id DESC";
        }

        const { results } = await db.prepare(query).bind(...params).all();
        const response = Response.json(results, { headers: cacheHeaders() });

        ctx.waitUntil(cache.put(cacheKey, response.clone()));
        return response;
      } catch (err) {
        return serverErrorResponse(err, "GET /api/visits/airports", db);
      }
    }

    // =========================================================================
    // GET /api/stats - Travel stats & total distance flown (uses db.batch)
    // =========================================================================
    if (request.method === "GET" && url.pathname === "/api/stats") {
      try {
        const cacheKey = buildVersionedCacheKey(url, "visits");
        const cached = await cache.match(cacheKey);
        if (cached) return cached;

        const username = url.searchParams.get("username");
        const whereClause = username ? "WHERE v.username = ?" : "";
        const bindParams = username ? [username] : [];

        const summaryStmt = db
          .prepare(
            `SELECT
              COUNT(*) AS total_visits,
              COUNT(DISTINCT v.iata_code) AS unique_airports,
              COUNT(DISTINCT a.country) AS unique_countries,
              MIN(v.visit_date) AS first_visit_date,
              MAX(v.visit_date) AS last_visit_date
            FROM airport_visits v
            LEFT JOIN airports a ON v.iata_code = a.iata_code
            ${whereClause}`
          )
          .bind(...bindParams);

        const topAirportsStmt = db
          .prepare(
            `SELECT
              v.iata_code,
              COALESCE(MAX(v.airport_name), a.name) AS airport_name,
              a.city,
              a.country,
              COUNT(*) AS visit_count
            FROM airport_visits v
            LEFT JOIN airports a ON v.iata_code = a.iata_code
            ${whereClause}
            GROUP BY v.iata_code
            ORDER BY visit_count DESC, MAX(v.visit_date) DESC
            LIMIT 10`
          )
          .bind(...bindParams);

        const countriesStmt = db
          .prepare(
            `SELECT
              a.country,
              COUNT(*) AS visit_count,
              COUNT(DISTINCT v.iata_code) AS unique_airports
            FROM airport_visits v
            INNER JOIN airports a ON v.iata_code = a.iata_code
            ${whereClause}
            GROUP BY a.country
            ORDER BY visit_count DESC`
          )
          .bind(...bindParams);

        const byYearStmt = db
          .prepare(
            `SELECT
              SUBSTR(v.visit_date, 1, 4) AS year,
              COUNT(*) AS visit_count,
              COUNT(DISTINCT v.iata_code) AS unique_airports
            FROM airport_visits v
            ${whereClause}
            GROUP BY year
            ORDER BY year DESC`
          )
          .bind(...bindParams);

        const flightsStmt = db
          .prepare(
            `SELECT
              v.iata_code,
              v.origin_iata,
              v.distance_km,
              a.latitude AS dest_lat,
              a.longitude AS dest_lon,
              orig.latitude AS orig_lat,
              orig.longitude AS orig_lon
            FROM airport_visits v
            LEFT JOIN airports a ON v.iata_code = a.iata_code
            LEFT JOIN airports orig ON v.origin_iata = orig.iata_code
            ${whereClause}
            ORDER BY v.visit_date ASC, v.id ASC`
          )
          .bind(...bindParams);

        // Execute all 5 analytical queries in a single D1 round-trip using db.batch()
        const [summaryRes, topAirportsRes, countriesRes, byYearRes, flightsRes] = await db.batch([
          summaryStmt,
          topAirportsStmt,
          countriesStmt,
          byYearStmt,
          flightsStmt,
        ]);

        // Calculate total distance flown (explicit origin->dest legs + sequential visits fallback)
        let totalDistanceKm = 0;
        let prevAirport = null;
        for (const leg of flightsRes.results || []) {
          let legKm = leg.distance_km;
          if (legKm == null && leg.orig_lat != null && leg.dest_lat != null) {
            legKm = calculateDistanceKm(leg.orig_lat, leg.orig_lon, leg.dest_lat, leg.dest_lon);
          } else if (
            legKm == null &&
            !leg.origin_iata &&
            prevAirport &&
            prevAirport.iata_code !== leg.iata_code &&
            prevAirport.dest_lat != null &&
            leg.dest_lat != null
          ) {
            legKm = calculateDistanceKm(
              prevAirport.dest_lat,
              prevAirport.dest_lon,
              leg.dest_lat,
              leg.dest_lon
            );
          }
          if (legKm != null) {
            totalDistanceKm += Number(legKm);
          }
          prevAirport = leg;
        }

        totalDistanceKm = Math.round(totalDistanceKm * 10) / 10;
        const totalDistanceMiles = Math.round(totalDistanceKm * KM_TO_MILES * 10) / 10;
        const summary = (summaryRes.results && summaryRes.results[0]) || {};

        const statsPayload = {
          username: username || "all",
          total_visits: summary.total_visits || 0,
          unique_airports: summary.unique_airports || 0,
          unique_countries: summary.unique_countries || 0,
          first_visit_date: summary.first_visit_date || null,
          last_visit_date: summary.last_visit_date || null,
          total_distance_km: totalDistanceKm,
          total_distance_miles: totalDistanceMiles,
          most_visited_airports: topAirportsRes.results || [],
          countries_visited: countriesRes.results || [],
          visits_by_year: byYearRes.results || [],
        };

        const response = Response.json(statsPayload, { headers: cacheHeaders() });
        ctx.waitUntil(cache.put(cacheKey, response.clone()));
        return response;
      } catch (err) {
        return serverErrorResponse(err, "GET /api/stats", db);
      }
    }

    // =========================================================================
    // GET /api/flights - Lookup origin & destination IATA by flight number (?flight_number=BA968)
    // =========================================================================
    if (
      request.method === "GET" &&
      (url.pathname === "/api/flights" || url.pathname.startsWith("/api/flights/"))
    ) {
      const rateLimitErr = await enforceRateLimit(
        request,
        env.FLIGHT_LOOKUP_LIMITER,
        "flights",
        db
      );
      if (rateLimitErr) return rateLimitErr;

      try {
        const cacheKey = buildVersionedCacheKey(url, "airports");
        const cached = await cache.match(cacheKey);
        if (cached) return cached;

        const pathFlight = url.pathname.startsWith("/api/flights/")
          ? decodeURIComponent(url.pathname.slice("/api/flights/".length))
          : null;
        const flightNumber =
          pathFlight ||
          url.searchParams.get("flight_number") ||
          url.searchParams.get("flight") ||
          url.searchParams.get("callsign");

        if (!flightNumber) {
          return respond(
            { error: "Provide a flight_number query parameter (e.g. ?flight_number=BA968)" },
            { status: 400 }
          );
        }

        const cleanedFlight = String(flightNumber).trim().toUpperCase().replace(/\s+/g, "");
        if (
          cleanedFlight.length < 2 ||
          cleanedFlight.length > MAX_FLIGHT_NUMBER_LENGTH ||
          !/^[A-Z0-9]+$/.test(cleanedFlight)
        ) {
          return respond(
            { error: "Invalid flight_number format" },
            { status: 400 }
          );
        }

        const route = await resolveFlightRoute(db, cleanedFlight);
        if (!route) {
          return respond(
            {
              error: `Could not resolve route for flight '${cleanedFlight}'`,
            },
            { status: 404 }
          );
        }

        const response = Response.json(route, { headers: cacheHeaders() });
        ctx.waitUntil(cache.put(cacheKey, response.clone()));
        return response;
      } catch (err) {
        return serverErrorResponse(err, "GET /api/flights", db);
      }
    }

    // =========================================================================
    // GET /api/airports - Reference table lookup (?code=LHR, ?search=London, or ?lat=51.47&lon=-0.45)
    // =========================================================================
    if (request.method === "GET" && url.pathname === "/api/airports") {
      try {
        const cacheKey = buildVersionedCacheKey(url, "airports");
        const cached = await cache.match(cacheKey);
        if (cached) return cached;

        const code = url.searchParams.get("code");
        const search = url.searchParams.get("search");
        const latParam =
          url.searchParams.get("lat") ?? url.searchParams.get("latitude");
        const lonParam =
          url.searchParams.get("lon") ??
          url.searchParams.get("lng") ??
          url.searchParams.get("longitude");

        if (
          (latParam != null && latParam !== "") ||
          (lonParam != null && lonParam !== "")
        ) {
          if (!isValidCoordinatePair(latParam, lonParam)) {
            return respond(
              {
                error:
                  "Invalid coordinates: latitude must be in [-90, 90] and longitude must be in [-180, 180]",
              },
              { status: 400 }
            );
          }
          const limitParam = parseInt(url.searchParams.get("limit") || "5", 10) || 5;
          const maxKmRaw = url.searchParams.get("max_km");
          const maxKmParam =
            maxKmRaw != null && maxKmRaw !== "" ? Number(maxKmRaw) : null;
          if (maxKmParam != null && (!Number.isFinite(maxKmParam) || maxKmParam <= 0)) {
            return respond(
              { error: "max_km must be a positive number" },
              { status: 400 }
            );
          }

          const nearest = await findNearestAirports(
            db,
            latParam,
            lonParam,
            limitParam,
            maxKmParam
          );
          const response = Response.json(nearest, { headers: cacheHeaders() });
          ctx.waitUntil(cache.put(cacheKey, response.clone()));
          return response;
        }

        let query = "SELECT iata_code, name, city, country, latitude, longitude FROM airports";
        const params = [];

        if (code) {
          query += " WHERE iata_code = ?";
          params.push(code.trim().toUpperCase());
        } else if (search) {
          const pattern = `%${search.trim().slice(0, 40)}%`;
          query += " WHERE iata_code LIKE ? OR name LIKE ? OR city LIKE ? OR country LIKE ?";
          params.push(pattern, pattern, pattern, pattern);
        }

        query += " ORDER BY iata_code ASC LIMIT 200";

        const { results } = await db.prepare(query).bind(...params).all();
        const response = Response.json(results, { headers: cacheHeaders() });
        ctx.waitUntil(cache.put(cacheKey, response.clone()));
        return response;
      } catch (err) {
        return serverErrorResponse(err, "GET /api/airports", db);
      }
    }

    // =========================================================================
    // POST /api/airports - Add or batch-upsert reference airports (Admin Only)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/airports") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "admin"
      );
      if (errorResponse) return errorResponse;
      if (!isUserAdmin(user)) {
        return respond(
          { error: "Forbidden: Administrator privileges required to modify reference airports" },
          { status: 403 }
        );
      }

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(
        request,
        db,
        { allowArray: true }
      );
      if (jsonErr) return jsonErr;

      try {
        const items = Array.isArray(body)
          ? body
          : Array.isArray(body.airports)
          ? body.airports
          : [body];

        if (items.length === 0) {
          return respond({ error: "No airport records provided" }, { status: 400 });
        }

        if (items.length > MAX_BATCH_SIZE) {
          return respond(
            { error: `Batch size cannot exceed ${MAX_BATCH_SIZE} airports per request` },
            { status: 400 }
          );
        }

        const stmt = db.prepare(
          `INSERT INTO airports (iata_code, name, city, country, latitude, longitude)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(iata_code) DO UPDATE SET
             name = excluded.name,
             city = COALESCE(excluded.city, airports.city),
             country = COALESCE(excluded.country, airports.country),
             latitude = excluded.latitude,
             longitude = excluded.longitude`
        );

        const batchStatements = [];
        for (const item of items) {
          if (
            !item ||
            typeof item !== "object" ||
            !item.iata_code ||
            !item.name ||
            item.latitude == null ||
            item.longitude == null
          ) {
            return respond(
              { error: "Each airport requires iata_code, name, latitude, and longitude" },
              { status: 400 }
            );
          }

          const cleanCode = String(item.iata_code).trim().toUpperCase();
          if (!isValidIataCode(cleanCode)) {
            return respond(
              { error: `Invalid IATA airport code '${cleanCode}'` },
              { status: 400 }
            );
          }

          if (!isValidCoordinatePair(item.latitude, item.longitude)) {
            return respond(
              {
                error: `Invalid coordinates for '${cleanCode}': latitude must be in [-90, 90] and longitude in [-180, 180]`,
              },
              { status: 400 }
            );
          }

          const cleanName = String(item.name).trim();
          const cleanCity = item.city ? String(item.city).trim() : null;
          const cleanCountry = item.country ? String(item.country).trim() : null;
          if (
            !cleanName ||
            cleanName.length > MAX_NAME_LENGTH ||
            (cleanCity && cleanCity.length > MAX_NAME_LENGTH) ||
            (cleanCountry && cleanCountry.length > MAX_NAME_LENGTH)
          ) {
            return respond(
              { error: `Airport name, city, and country must not exceed ${MAX_NAME_LENGTH} characters` },
              { status: 400 }
            );
          }

          batchStatements.push(
            stmt.bind(
              cleanCode,
              cleanName,
              cleanCity,
              cleanCountry,
              Number(item.latitude),
              Number(item.longitude)
            )
          );
        }

        const results = await db.batch(batchStatements);
        const totalChanges = results.reduce((acc, r) => acc + (r.meta?.changes || 0), 0);

        ctx.waitUntil(invalidateAirportCaches(cache, url.origin));
        return respond({ success: true, count: batchStatements.length, changes: totalChanges });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/airports", db);
      }
    }

    // =========================================================================
    // POST /api/visits - Single visit insert (Protected by session_token or visits:write API key)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/visits") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "visits:write"
      );
      if (errorResponse) return errorResponse;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const { iata_code, airport_name, visit_date, notes, origin_iata, flight_number } = body;
        const rawLat = body.latitude ?? body.lat ?? null;
        const rawLon = body.longitude ?? body.lon ?? body.lng ?? null;
        const hasAnyCoord =
          (rawLat != null && rawLat !== "") || (rawLon != null && rawLon !== "");
        let gpsLat = null;
        let gpsLon = null;
        let hasGps = false;

        if (hasAnyCoord) {
          gpsLat =
            rawLat != null && rawLat !== ""
              ? Number(String(rawLat).trim().replace(",", "."))
              : NaN;
          gpsLon =
            rawLon != null && rawLon !== ""
              ? Number(String(rawLon).trim().replace(",", "."))
              : NaN;
          if (!isValidCoordinatePair(gpsLat, gpsLon)) {
            return respond(
              {
                error:
                  "Invalid GPS coordinates: latitude must be in [-90, 90] and longitude must be in [-180, 180]",
              },
              { status: 400 }
            );
          }
          hasGps = true;
        }

        // Non-admin users always log visits under their own username
        const username =
          user.isAdmin && body.username
            ? String(body.username).trim()
            : user.username || null;
        if (!username) {
          return respond({ error: "Missing required field: username" }, { status: 400 });
        }

        // Default visit_date to today's ISO date (`YYYY-MM-DD`) whenever omitted or empty
        const resolvedVisitDate =
          (visit_date && String(visit_date).trim()) ||
          new Date().toISOString().slice(0, 10);

        if (!isValidIsoDate(resolvedVisitDate)) {
          return respond(
            { error: "Invalid visit_date. Expected a valid ISO calendar date (YYYY-MM-DD)" },
            { status: 400 }
          );
        }

        if (notes != null && String(notes).length > MAX_NOTES_LENGTH) {
          return respond(
            { error: `Notes must not exceed ${MAX_NOTES_LENGTH} characters` },
            { status: 400 }
          );
        }

        if (airport_name != null && String(airport_name).length > MAX_NAME_LENGTH) {
          return respond(
            { error: `airport_name must not exceed ${MAX_NAME_LENGTH} characters` },
            { status: 400 }
          );
        }

        const cleanFlightNumber =
          flight_number && String(flight_number).trim()
            ? String(flight_number).trim().toUpperCase().replace(/\s+/g, "")
            : null;

        if (
          cleanFlightNumber &&
          (cleanFlightNumber.length > MAX_FLIGHT_NUMBER_LENGTH ||
            !/^[A-Z0-9-]+$/.test(cleanFlightNumber))
        ) {
          return respond(
            { error: `Invalid flight_number (max ${MAX_FLIGHT_NUMBER_LENGTH} alphanumeric characters)` },
            { status: 400 }
          );
        }

        let visitedCode = iata_code ? String(iata_code).trim().toUpperCase() : "";
        let flightDestCode = body.destination_iata
          ? String(body.destination_iata).trim().toUpperCase()
          : "";
        let detectedFromGps = false;
        let gpsDistanceKm = null;

        // 1. If GPS coordinates are provided and iata_code wasn't explicitly typed, the GPS airport IS the visited airport
        if (hasGps && !visitedCode) {
          const maxRadiusKm =
            body.max_distance_km != null && Number.isFinite(Number(body.max_distance_km))
              ? Number(body.max_distance_km)
              : 35;
          if (maxRadiusKm <= 0 || maxRadiusKm > 500) {
            return respond(
              { error: "max_distance_km must be between 1 and 500" },
              { status: 400 }
            );
          }

          // Query without maxKm first so we can report the closest airport if outside maxRadiusKm
          const nearestList = await findNearestAirports(db, gpsLat, gpsLon, 1);
          const closest = nearestList[0];

          if (!closest) {
            return respond(
              { error: "No airports found in reference database for GPS lookup" },
              { status: 400 }
            );
          }

          if (closest.distance_from_location_km > maxRadiusKm) {
            return respond(
              {
                error: `No airport found within ${maxRadiusKm} km of your GPS coordinates. Closest airport is ${closest.name} (${closest.iata_code}) at ${closest.distance_from_location_km} km away.`,
                closest_airport: closest,
              },
              { status: 400 }
            );
          }

          visitedCode = closest.iata_code.toUpperCase();
          detectedFromGps = true;
          gpsDistanceKm = closest.distance_from_location_km;
        }

        let origCode =
          origin_iata && String(origin_iata).trim()
            ? String(origin_iata).trim().toUpperCase()
            : null;

        // 2. If a flight_number was provided and either origin_iata or visitedCode is missing, look up the flight route
        let resolvedRoute = null;
        if (cleanFlightNumber && (!origCode || !visitedCode)) {
          resolvedRoute = await resolveFlightRoute(db, cleanFlightNumber);
          if (resolvedRoute) {
            if (!origCode && resolvedRoute.origin_iata) {
              origCode = resolvedRoute.origin_iata;
            }
            if (!flightDestCode && resolvedRoute.destination_iata) {
              flightDestCode = resolvedRoute.destination_iata;
            }
            if (!visitedCode) {
              visitedCode = flightDestCode || origCode || "";
            }
          }
        }

        if (
          flightDestCode &&
          origCode &&
          flightDestCode === origCode &&
          visitedCode &&
          visitedCode !== origCode
        ) {
          flightDestCode = visitedCode;
        }

        if (flightDestCode && !origCode && visitedCode && visitedCode !== flightDestCode) {
          origCode = visitedCode;
        }

        if (!visitedCode) {
          return respond(
            {
              error:
                "Missing required fields: provide iata_code, flight_number, or latitude and longitude for GPS check-in",
            },
            { status: 400 }
          );
        }

        // 3. If origin_iata is still blank and auto_origin is enabled, infer origin from the user's most recent airport visit
        if (!origCode && body.auto_origin === true && username) {
          const lastVisit = await db
            .prepare(
              "SELECT iata_code FROM airport_visits WHERE username = ? AND iata_code != ? ORDER BY visit_date DESC, id DESC LIMIT 1"
            )
            .bind(username, visitedCode)
            .first();
          if (lastVisit && lastVisit.iata_code) {
            origCode = String(lastVisit.iata_code).trim().toUpperCase();
          }
        }

        if (!flightDestCode) {
          flightDestCode = visitedCode;
        }

        if (!origin_iata && !flightDestCode && origCode === visitedCode) {
          origCode = null;
        }

        // Validate that visitedCode, origCode, and flightDestCode exist in the airports reference table
        const airportMap = await lookupAirportsMap(db, [
          visitedCode,
          origCode,
          flightDestCode,
        ]);
        const visitedAirport = airportMap.get(visitedCode);
        if (!visitedAirport) {
          return respond(
            { error: `Invalid or unknown iata_code '${visitedCode}'. It must match an airport in /api/airports.` },
            { status: 400 }
          );
        }

        const origAirport = origCode ? airportMap.get(origCode) : null;
        if (origCode && !origAirport) {
          return respond(
            { error: `Invalid or unknown origin_iata '${origCode}'. It must match an airport in /api/airports.` },
            { status: 400 }
          );
        }

        const destAirport = flightDestCode
          ? airportMap.get(flightDestCode) || visitedAirport
          : visitedAirport;

        const resolvedName =
          airport_name ? String(airport_name).trim() : visitedAirport.name || null;

        const distanceKm =
          origAirport &&
          destAirport &&
          origAirport.iata_code !== destAirport.iata_code
            ? calculateDistanceKm(
                origAirport.latitude,
                origAirport.longitude,
                destAirport.latitude,
                destAirport.longitude
              )
            : null;

        const info = await db
          .prepare(
            `INSERT INTO airport_visits
              (iata_code, airport_name, visit_date, notes, username, origin_iata, destination_iata, flight_number, distance_km)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(
            visitedCode,
            resolvedName,
            resolvedVisitDate,
            notes != null && String(notes).trim() !== "" ? String(notes) : null,
            username,
            origCode,
            flightDestCode,
            cleanFlightNumber,
            distanceKm
          )
          .run();

        ctx.waitUntil(invalidateVisitCaches(cache, url.origin, [username]));

        const hasRoute = origCode && flightDestCode && origCode !== flightDestCode;
        const routeLabel = hasRoute
          ? `${origCode} → ${flightDestCode}`
          : visitedCode;
        const routeParts = [routeLabel];
        if (cleanFlightNumber) routeParts.push(cleanFlightNumber);
        if (distanceKm != null) routeParts.push(`${distanceKm} km`);
        const detailsBadge = routeParts.join(" · ");

        return respond({
          success: true,
          id: info.meta.last_row_id,
          username,
          iata_code: visitedCode,
          origin_iata: origCode,
          destination_iata: flightDestCode,
          flight_number: cleanFlightNumber,
          airport_name: resolvedName,
          city: visitedAirport.city || null,
          country: visitedAirport.country || null,
          visit_date: resolvedVisitDate,
          distance_km: distanceKm,
          detected_from_gps: detectedFromGps,
          gps_distance_km: gpsDistanceKm,
          changes: info.meta.changes,
          message: detectedFromGps
            ? `Checked in at ${resolvedName} (${detailsBadge}) — ${gpsDistanceKm} km away! ✈️`
            : `Checked in at ${resolvedName} (${detailsBadge})! ✈️`,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/visits", db);
      }
    }

    // =========================================================================
    // POST /api/visits/batch - Bulk insert visits via D1 db.batch() (Protected)
    // =========================================================================
    if (request.method === "POST" && url.pathname === "/api/visits/batch") {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "visits:write"
      );
      if (errorResponse) return errorResponse;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(
        request,
        db,
        { allowArray: true }
      );
      if (jsonErr) return jsonErr;

      try {
        const visits = Array.isArray(body) ? body : body.visits;

        if (!Array.isArray(visits) || visits.length === 0) {
          return respond(
            { error: "Request body must contain a non-empty 'visits' array" },
            { status: 400 }
          );
        }

        if (visits.length > MAX_BATCH_SIZE) {
          return respond(
            { error: `Batch size cannot exceed ${MAX_BATCH_SIZE} visits per request` },
            { status: 400 }
          );
        }

        const allCodes = [];
        for (const v of visits) {
          if (!v || typeof v !== "object" || !v.iata_code || !v.visit_date) {
            return respond(
              { error: "Every visit in batch must include iata_code and visit_date" },
              { status: 400 }
            );
          }
          if (!isValidIsoDate(v.visit_date)) {
            return respond(
              { error: `Invalid visit_date '${v.visit_date}'. Expected ISO format YYYY-MM-DD` },
              { status: 400 }
            );
          }
          if (v.notes != null && String(v.notes).length > MAX_NOTES_LENGTH) {
            return respond(
              { error: `Notes must not exceed ${MAX_NOTES_LENGTH} characters` },
              { status: 400 }
            );
          }
          if (v.airport_name != null && String(v.airport_name).length > MAX_NAME_LENGTH) {
            return respond(
              { error: `airport_name must not exceed ${MAX_NAME_LENGTH} characters` },
              { status: 400 }
            );
          }
          if (
            v.flight_number != null &&
            String(v.flight_number).trim().length > MAX_FLIGHT_NUMBER_LENGTH
          ) {
            return respond(
              { error: `flight_number must not exceed ${MAX_FLIGHT_NUMBER_LENGTH} characters` },
              { status: 400 }
            );
          }

          allCodes.push(v.iata_code);
          if (v.origin_iata) allCodes.push(v.origin_iata);
          if (v.destination_iata) allCodes.push(v.destination_iata);
        }

        const airportMap = await lookupAirportsMap(db, allCodes);
        const insertStmt = db.prepare(
          `INSERT INTO airport_visits
            (iata_code, airport_name, visit_date, notes, username, origin_iata, destination_iata, flight_number, distance_km)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        );

        const statements = [];
        const affectedUsers = new Set();

        for (const v of visits) {
          const destCode = String(v.iata_code).trim().toUpperCase();
          const origCode = v.origin_iata ? String(v.origin_iata).trim().toUpperCase() : null;
          const explicitDest = v.destination_iata
            ? String(v.destination_iata).trim().toUpperCase()
            : destCode;
          const destAirport = airportMap.get(destCode);
          if (!destAirport) {
            return respond(
              { error: `Invalid or unknown iata_code '${destCode}'. It must match an airport in /api/airports.` },
              { status: 400 }
            );
          }

          const origAirport = origCode ? airportMap.get(origCode) : null;
          if (origCode && !origAirport) {
            return respond(
              { error: `Invalid or unknown origin_iata '${origCode}'. It must match an airport in /api/airports.` },
              { status: 400 }
            );
          }

          const routeDestAirport = airportMap.get(explicitDest) || destAirport;
          const resolvedName = v.airport_name
            ? String(v.airport_name).trim()
            : destAirport.name || null;
          const distanceKm =
            origAirport &&
            routeDestAirport &&
            origAirport.iata_code !== routeDestAirport.iata_code
              ? calculateDistanceKm(
                  origAirport.latitude,
                  origAirport.longitude,
                  routeDestAirport.latitude,
                  routeDestAirport.longitude
                )
              : null;

          const resolvedUsername =
            user.isAdmin && v.username
              ? String(v.username).trim()
              : user.username || null;
          if (!resolvedUsername) {
            return respond({ error: "Missing required field: username" }, { status: 400 });
          }
          affectedUsers.add(resolvedUsername);

          const cleanFlight = v.flight_number
            ? String(v.flight_number).trim().toUpperCase().replace(/\s+/g, "")
            : null;

          statements.push(
            insertStmt.bind(
              destCode,
              resolvedName,
              String(v.visit_date).trim(),
              v.notes || null,
              resolvedUsername,
              origCode,
              explicitDest,
              cleanFlight,
              distanceKm
            )
          );
        }

        const batchResults = await db.batch(statements);
        const totalInserted = batchResults.reduce((sum, r) => sum + (r.meta?.changes || 0), 0);

        ctx.waitUntil(invalidateVisitCaches(cache, url.origin, [...affectedUsers]));

        return respond({
          success: true,
          inserted: totalInserted,
          batch_size: statements.length,
        });
      } catch (err) {
        return serverErrorResponse(err, "POST /api/visits/batch", db);
      }
    }

    // =========================================================================
    // PATCH or PUT /api/visits (or /api/visits/:id) - Edit/update a visit (Protected + Owner/Admin)
    // =========================================================================
    if (
      (request.method === "PATCH" || request.method === "PUT") &&
      (url.pathname === "/api/visits" || url.pathname.startsWith("/api/visits/"))
    ) {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "visits:write"
      );
      if (errorResponse) return errorResponse;

      const { data: body, errorResponse: jsonErr } = await parseJsonBody(request, db);
      if (jsonErr) return jsonErr;

      try {
        const pathId = url.pathname.startsWith("/api/visits/")
          ? url.pathname.slice("/api/visits/".length)
          : null;
        const rawVisitId = pathId || body.id;
        const visitId = Number(rawVisitId);

        if (!rawVisitId || !Number.isInteger(visitId) || visitId <= 0) {
          return respond({ error: "Missing or invalid required field: id" }, { status: 400 });
        }

        const existing = await db
          .prepare("SELECT * FROM airport_visits WHERE id = ?")
          .bind(visitId)
          .first();

        if (!existing) {
          return respond({ error: "No record found with the provided id" }, { status: 404 });
        }

        // Enforce ownership: regular users may only edit their own visits
        if (!user.isAdmin && existing.username !== user.username) {
          return respond(
            { error: "Forbidden: You can only edit your own visits" },
            { status: 403 }
          );
        }

        if (body.visit_date !== undefined && !isValidIsoDate(body.visit_date)) {
          return respond(
            { error: "Invalid visit_date. Expected ISO calendar date YYYY-MM-DD" },
            { status: 400 }
          );
        }

        if (body.notes !== undefined && body.notes !== null && String(body.notes).length > MAX_NOTES_LENGTH) {
          return respond(
            { error: `Notes must not exceed ${MAX_NOTES_LENGTH} characters` },
            { status: 400 }
          );
        }

        if (
          body.airport_name !== undefined &&
          body.airport_name !== null &&
          String(body.airport_name).length > MAX_NAME_LENGTH
        ) {
          return respond(
            { error: `airport_name must not exceed ${MAX_NAME_LENGTH} characters` },
            { status: 400 }
          );
        }

        const nextIata = body.iata_code
          ? String(body.iata_code).trim().toUpperCase()
          : existing.iata_code;
        let nextOrigin =
          body.origin_iata !== undefined
            ? body.origin_iata
              ? String(body.origin_iata).trim().toUpperCase()
              : null
            : existing.origin_iata;
        let nextDestIata =
          body.destination_iata !== undefined
            ? body.destination_iata
              ? String(body.destination_iata).trim().toUpperCase()
              : null
            : existing.destination_iata || null;
        const nextFlightNumber =
          body.flight_number !== undefined
            ? body.flight_number
              ? String(body.flight_number).trim().toUpperCase().replace(/\s+/g, "")
              : null
            : existing.flight_number;

        if (
          nextFlightNumber &&
          (nextFlightNumber.length > MAX_FLIGHT_NUMBER_LENGTH ||
            !/^[A-Z0-9-]+$/.test(nextFlightNumber))
        ) {
          return respond(
            { error: `Invalid flight_number (max ${MAX_FLIGHT_NUMBER_LENGTH} alphanumeric characters)` },
            { status: 400 }
          );
        }

        if (
          nextFlightNumber &&
          body.origin_iata === undefined &&
          (!nextOrigin || (!nextDestIata && !nextIata))
        ) {
          const resolvedRoute = await resolveFlightRoute(db, nextFlightNumber);
          if (resolvedRoute) {
            if (!nextOrigin) {
              nextOrigin = resolvedRoute.origin_iata || nextOrigin;
            }
            if (!nextDestIata) {
              nextDestIata = resolvedRoute.destination_iata || nextDestIata;
            }
          }
        }

        if (!nextDestIata || (nextOrigin && nextDestIata === nextOrigin && nextIata !== nextOrigin)) {
          nextDestIata = nextIata;
        }

        const airportMap = await lookupAirportsMap(db, [
          nextIata,
          nextOrigin,
          nextDestIata,
        ]);
        const visitedAirport = airportMap.get(nextIata);
        if (!visitedAirport) {
          return respond(
            { error: `Invalid or unknown iata_code '${nextIata}'. It must match an airport in /api/airports.` },
            { status: 400 }
          );
        }

        const origAirport = nextOrigin ? airportMap.get(nextOrigin) : null;
        if (nextOrigin && !origAirport) {
          return respond(
            { error: `Invalid or unknown origin_iata '${nextOrigin}'. It must match an airport in /api/airports.` },
            { status: 400 }
          );
        }

        const destAirport = nextDestIata
          ? airportMap.get(nextDestIata) || visitedAirport
          : visitedAirport;

        let nextAirportName =
          body.airport_name !== undefined ? body.airport_name : existing.airport_name;
        if (body.iata_code && body.airport_name === undefined && visitedAirport) {
          nextAirportName = visitedAirport.name;
        }

        const nextDistanceKm =
          origAirport &&
          destAirport &&
          origAirport.iata_code !== destAirport.iata_code
            ? calculateDistanceKm(
                origAirport.latitude,
                origAirport.longitude,
                destAirport.latitude,
                destAirport.longitude
              )
            : body.origin_iata === null
            ? null
            : existing.distance_km ?? null;

        const nextVisitDate =
          body.visit_date !== undefined ? String(body.visit_date).trim() : existing.visit_date;
        const nextNotes = body.notes !== undefined ? body.notes : existing.notes;
        const nextUsername =
          user.isAdmin && body.username
            ? String(body.username).trim()
            : existing.username;

        const info = await db
          .prepare(
            `UPDATE airport_visits
             SET iata_code = ?,
                 airport_name = ?,
                 visit_date = ?,
                 notes = ?,
                 username = ?,
                 origin_iata = ?,
                 destination_iata = ?,
                 flight_number = ?,
                 distance_km = ?
             WHERE id = ?`
          )
          .bind(
            nextIata,
            nextAirportName,
            nextVisitDate,
            nextNotes,
            nextUsername,
            nextOrigin,
            nextDestIata,
            nextFlightNumber,
            nextDistanceKm,
            visitId
          )
          .run();

        ctx.waitUntil(
          invalidateVisitCaches(cache, url.origin, [existing.username, nextUsername])
        );

        return respond({
          success: true,
          id: visitId,
          changes: info.meta.changes,
          distance_km: nextDistanceKm,
        });
      } catch (err) {
        return serverErrorResponse(err, "PATCH /api/visits", db);
      }
    }

    // =========================================================================
    // DELETE /api/visits (or /api/visits/:id) - Protected delete access (Owner/Admin)
    // =========================================================================
    if (
      request.method === "DELETE" &&
      (url.pathname === "/api/visits" || url.pathname.startsWith("/api/visits/"))
    ) {
      const { user, errorResponse } = await authenticateRequest(
        request,
        env,
        db,
        ctx,
        "visits:write"
      );
      if (errorResponse) return errorResponse;

      let body = {};
      if (!url.pathname.startsWith("/api/visits/")) {
        const { data: parsedBody, errorResponse: jsonErr } = await parseJsonBody(
          request,
          db,
          { optional: true }
        );
        if (jsonErr) return jsonErr;
        body = parsedBody;
      }

      try {
        const pathId = url.pathname.startsWith("/api/visits/")
          ? url.pathname.slice("/api/visits/".length)
          : null;
        const rawId = pathId || url.searchParams.get("id") || body.id;
        const id = Number(rawId);

        if (!rawId || !Number.isInteger(id) || id <= 0) {
          return respond({ error: "Missing or invalid required field: id" }, { status: 400 });
        }

        const existing = await db
          .prepare("SELECT id, username FROM airport_visits WHERE id = ?")
          .bind(id)
          .first();

        if (!existing) {
          return respond(
            { error: "No record found with the provided id" },
            { status: 404 }
          );
        }

        if (!user.isAdmin && existing.username !== user.username) {
          return respond(
            { error: "Forbidden: You can only delete your own visits" },
            { status: 403 }
          );
        }

        const info = await db
          .prepare("DELETE FROM airport_visits WHERE id = ?")
          .bind(id)
          .run();

        ctx.waitUntil(invalidateVisitCaches(cache, url.origin, [existing.username]));

        return respond({ success: true, changes: info.meta.changes });
      } catch (err) {
        return serverErrorResponse(err, "DELETE /api/visits", db);
      }
    }

    if (
      request.method === "GET" &&
      (url.pathname === "/" ||
        url.pathname === "" ||
        url.pathname === "/api" ||
        url.pathname === "/api/")
    ) {
      return new Response(
        "Airport Tracker API is running. Endpoints: POST /api/login, POST /api/2fa/totp/setup, POST /api/webauthn/*, GET/POST/PATCH/DELETE /api/visits, GET /api/stats, GET/POST /api/airports",
        { status: 200, headers: PUBLIC_CORS_HEADERS }
      );
    }

    return respond(
      { error: `Endpoint not found: ${request.method} ${url.pathname}` },
      { status: 404 }
    );
}
