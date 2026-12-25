import {
	env,
	createExecutionContext,
	waitOnExecutionContext,
	SELF,
} from "cloudflare:test";
import { describe, it, expect } from "vitest";
import worker from "../src";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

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

async function generateTotpCodeForTest(secretBase32) {
	const counter = Math.floor(Date.now() / 30000);
	const keyBytes = base32ToBytes(secretBase32);
	const counterBytes = new ArrayBuffer(8);
	new DataView(counterBytes).setUint32(4, counter, false);
	const key = await crypto.subtle.importKey(
		"raw",
		keyBytes,
		{ name: "HMAC", hash: "SHA-1" },
		false,
		["sign"]
	);
	const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes));
	const offset = hmac[hmac.length - 1] & 0x0f;
	const binary =
		((hmac[offset] & 0x7f) << 24) |
		((hmac[offset + 1] & 0xff) << 16) |
		((hmac[offset + 2] & 0xff) << 8) |
		(hmac[offset + 3] & 0xff);
	return String(binary % 1_000_000).padStart(6, "0");
}

function bytesToBase64Url(bytes) {
	let binary = "";
	for (const b of bytes) {
		binary += String.fromCharCode(b);
	}
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function p1363ToDerSignature(p1363Bytes) {
	const r = p1363Bytes.slice(0, 32);
	const s = p1363Bytes.slice(32, 64);
	const encodeInt = (buf) => {
		let i = 0;
		while (i < buf.length - 1 && buf[i] === 0) i++;
		const sliced = buf.slice(i);
		if (sliced[0] & 0x80) {
			const padded = new Uint8Array(sliced.length + 1);
			padded[0] = 0;
			padded.set(sliced, 1);
			return padded;
		}
		return sliced;
	};
	const rEnc = encodeInt(r);
	const sEnc = encodeInt(s);
	const totalLen = 2 + rEnc.length + 2 + sEnc.length;
	const der = new Uint8Array(2 + totalLen);
	let offset = 0;
	der[offset++] = 0x30;
	der[offset++] = totalLen;
	der[offset++] = 0x02;
	der[offset++] = rEnc.length;
	der.set(rEnc, offset);
	offset += rEnc.length;
	der[offset++] = 0x02;
	der[offset++] = sEnc.length;
	der.set(sEnc, offset);
	return der;
}

async function generateOidcSigningSetup(kid = "test-oidc-key-1") {
	const keyPair = await crypto.subtle.generateKey(
		{ name: "ECDSA", namedCurve: "P-256" },
		true,
		["sign", "verify"]
	);
	const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
	publicJwk.kid = kid;
	publicJwk.alg = "ES256";
	publicJwk.use = "sig";
	return {
		privateKey: keyPair.privateKey,
		jwks: { keys: [publicJwk] },
		kid,
	};
}

async function signOidcJwt(claims, privateKey, kid = "test-oidc-key-1") {
	const header = bytesToBase64Url(
		new TextEncoder().encode(JSON.stringify({ alg: "ES256", typ: "JWT", kid }))
	);
	const payload = bytesToBase64Url(
		new TextEncoder().encode(JSON.stringify(claims))
	);
	const signingInput = new TextEncoder().encode(`${header}.${payload}`);
	const sigBuffer = await crypto.subtle.sign(
		{ name: "ECDSA", hash: "SHA-256" },
		privateKey,
		signingInput
	);
	const sig = bytesToBase64Url(new Uint8Array(sigBuffer));
	return `${header}.${payload}.${sig}`;
}

async function buildAuthenticatorData(
	rpId,
	signCount = 1,
	userPresent = true,
	userVerified = true
) {
	const rpIdHash = new Uint8Array(
		await crypto.subtle.digest("SHA-256", new TextEncoder().encode(rpId))
	);
	const authData = new Uint8Array(37);
	authData.set(rpIdHash, 0);
	authData[32] = (userPresent ? 0x01 : 0x00) | (userVerified ? 0x04 : 0x00);
	new DataView(authData.buffer).setUint32(33, signCount, false);
	return authData;
}

describe("airport tracker worker", () => {
	it("responds with my message (unit style)", async () => {
		const request = new Request("http://example.com");
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		expect(await response.text()).toMatchInlineSnapshot(`"Airport Tracker API is running. Endpoints: POST /api/login, POST /api/2fa/totp/setup, POST /api/webauthn/*, GET/POST/PATCH/DELETE /api/visits, GET /api/stats, GET/POST /api/airports"`);
	});

	it("responds with my message (integration style) and handles CORS OPTIONS preflight", async () => {
		const response = await SELF.fetch("http://example.com");
		expect(await response.text()).toMatchInlineSnapshot(`"Airport Tracker API is running. Endpoints: POST /api/login, POST /api/2fa/totp/setup, POST /api/webauthn/*, GET/POST/PATCH/DELETE /api/visits, GET /api/stats, GET/POST /api/airports"`);

		const optionsRes = await SELF.fetch("http://example.com/api/visits", {
			method: "OPTIONS",
		});
		expect(optionsRes.status).toBe(204);
		expect(optionsRes.headers.get("Access-Control-Allow-Origin")).toBe("*");
	});

	it("auto-migrates plaintext passwords to PBKDF2, manages multi-device sessions, enforces brute-force lockout, and authenticates with API keys", async () => {
		await env.DB.prepare("DELETE FROM users").run();
		await env.DB.prepare(
			"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'legacyPlainPassword', 'admin', 'approved')"
		).run();

		// 1. Login with legacy plaintext password -> should succeed and auto-upgrade password in D1 to PBKDF2
		const loginRes = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json", "User-Agent": "DesktopBrowser/1.0" },
			body: JSON.stringify({ username: "CharlieM312", password: "legacyPlainPassword" }),
		});
		expect(loginRes.status).toBe(200);
		const loginData = await loginRes.json();
		expect(loginData.success).toBe(true);
		expect(loginData.token).toBeTruthy();

		const upgradedUser = await env.DB.prepare("SELECT password FROM users WHERE username = 'CharlieM312'").first();
		expect(upgradedUser.password.startsWith("pbkdf2$")).toBe(true);

		// 2. Multi-device session: login from a second device and list active sessions
		const secondLoginRes = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json", "User-Agent": "MobileSafari/1.0" },
			body: JSON.stringify({ username: "CharlieM312", password: "legacyPlainPassword" }),
		});
		expect(secondLoginRes.status).toBe(200);
		const secondLoginData = await secondLoginRes.json();

		const sessionsRes = await SELF.fetch("http://example.com/api/sessions", {
			headers: { Authorization: `Bearer ${loginData.token}` },
		});
		expect(sessionsRes.status).toBe(200);
		const sessionsData = await sessionsRes.json();
		expect(sessionsData.sessions.length).toBe(2);

		// Revoke specific session by ID, then revoke all_others
		const otherSession = sessionsData.sessions.find((s) => !s.is_current);
		if (otherSession) {
			const singleRevoke = await SELF.fetch(`http://example.com/api/sessions/${otherSession.id}`, {
				method: "DELETE",
				headers: { Authorization: `Bearer ${loginData.token}` },
			});
			expect(singleRevoke.status).toBe(200);
		}

		const revokeRes = await SELF.fetch("http://example.com/api/sessions?all_others=true", {
			method: "DELETE",
			headers: { Authorization: `Bearer ${loginData.token}` },
		});
		expect(revokeRes.status).toBe(200);

		// 3. Change password via PATCH /api/user/password (including error cases)
		const shortPwRes = await SELF.fetch("http://example.com/api/user/password", {
			method: "PATCH",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${loginData.token}` },
			body: JSON.stringify({ current_password: "legacyPlainPassword", new_password: "short" }),
		});
		expect(shortPwRes.status).toBe(400);

		const wrongCurrentPwRes = await SELF.fetch("http://example.com/api/user/password", {
			method: "PATCH",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${loginData.token}` },
			body: JSON.stringify({ current_password: "wrongPassword", new_password: "NewSecurePassword123!" }),
		});
		expect(wrongCurrentPwRes.status).toBe(401);

		const pwRes = await SELF.fetch("http://example.com/api/user/password", {
			method: "PATCH",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${loginData.token}`,
			},
			body: JSON.stringify({
				current_password: "legacyPlainPassword",
				new_password: "NewSecurePassword123!",
				revoke_other_sessions: true,
			}),
		});
		expect(pwRes.status).toBe(200);

		// 4. Create, list, use & revoke a Personal Access Token / API key (`atk_...`)
		const keyCreateRes = await SELF.fetch("http://example.com/api/api-keys", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${loginData.token}`,
			},
			body: JSON.stringify({ label: "iOS Shortcut", expires_in_days: 30 }),
		});
		expect(keyCreateRes.status).toBe(201);
		const keyCreateData = await keyCreateRes.json();
		expect(keyCreateData.api_key.startsWith("atk_")).toBe(true);

		const listKeysRes = await SELF.fetch("http://example.com/api/api-keys", {
			headers: { Authorization: `Bearer ${loginData.token}` },
		});
		expect(listKeysRes.status).toBe(200);
		const listKeysData = await listKeysRes.json();
		expect(listKeysData.api_keys.length).toBe(1);

		const statusWithApiKey = await SELF.fetch("http://example.com/api/2fa/status", {
			headers: { Authorization: `Bearer ${keyCreateData.api_key}` },
		});
		expect(statusWithApiKey.status).toBe(200);
		const statusBody = await statusWithApiKey.json();
		expect(statusBody.username).toBe("CharlieM312");
		expect(statusBody.has_password).toBe(true);

		// Delete API key
		const delKeyRes = await SELF.fetch(`http://example.com/api/api-keys/${listKeysData.api_keys[0].id}`, {
			method: "DELETE",
			headers: { Authorization: `Bearer ${loginData.token}` },
		});
		expect(delKeyRes.status).toBe(200);

		// Revoked API key should now return 401
		const revokedKeyRes = await SELF.fetch("http://example.com/api/2fa/status", {
			headers: { Authorization: `Bearer ${keyCreateData.api_key}` },
		});
		expect(revokedKeyRes.status).toBe(401);

		// 5. Brute-force lockout after 5 consecutive failed password attempts
		for (let i = 1; i <= 4; i++) {
			const badRes = await SELF.fetch("http://example.com/api/login", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ username: "CharlieM312", password: "wrong-password" }),
			});
			expect(badRes.status).toBe(401);
		}
		const fifthBadRes = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "CharlieM312", password: "wrong-password" }),
		});
		expect(fifthBadRes.status).toBe(429);
		const lockBody = await fifthBadRes.json();
		expect(lockBody.locked).toBe(true);

		// Locked account even rejects the right password while locked
		const whileLockedRes = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "CharlieM312", password: "NewSecurePassword123!" }),
		});
		expect(whileLockedRes.status).toBe(429);

		// Logout
		const logoutRes = await SELF.fetch("http://example.com/api/logout", {
			method: "POST",
			headers: { Authorization: `Bearer ${ secondLoginData.token }` },
		});
		expect(logoutRes.status).toBe(200);
	});

	it("handles account registration, admin approval/rejection, username renaming, and user deletion", async () => {
		await env.DB.prepare("DELETE FROM users").run();
		await env.DB.prepare(
			"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'adminPassword123', 'admin', 'approved')"
		).run();

		const adminLogin = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "CharlieM312", password: "adminPassword123" }),
		});
		const { token: adminToken } = await adminLogin.json();

		// 1. Request a new account via POST /api/register
		const regRes = await SELF.fetch("http://example.com/api/register", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				username: "pending_pilot",
				password: "pilotPassword123",
				email: "pilot@example.com",
			}),
		});
		expect(regRes.status).toBe(202);
		const regBody = await regRes.json();
		expect(regBody.pending_approval).toBe(true);

		// Duplicate registration returns 409
		const dupRes = await SELF.fetch("http://example.com/api/register", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				username: "pending_pilot",
				password: "pilotPassword123",
			}),
		});
		expect(dupRes.status).toBe(409);

		// 2. Pending user cannot log in before admin approval (403)
		const earlyLogin = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "pending_pilot", password: "pilotPassword123" }),
		});
		expect(earlyLogin.status).toBe(403);

		// 3. Admin lists pending users via GET /api/admin/users?status=pending
		const listPending = await SELF.fetch("http://example.com/api/admin/users?status=pending", {
			headers: { Authorization: `Bearer ${adminToken}` },
		});
		expect(listPending.status).toBe(200);
		const pendingData = await listPending.json();
		expect(pendingData.pending_count).toBe(1);

		// 4. Admin approves and renames the user via PATCH /api/admin/users/pending_pilot
		const approveRes = await SELF.fetch("http://example.com/api/admin/users/pending_pilot", {
			method: "PATCH",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${adminToken}`,
			},
			body: JSON.stringify({
				status: "approved",
				role: "user",
				new_username: "approved_pilot",
			}),
		});
		expect(approveRes.status).toBe(200);
		const approveData = await approveRes.json();
		expect(approveData.username).toBe("approved_pilot");

		// 5. Approved user can now sign in and rename their own username
		const pilotLogin = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "approved_pilot", password: "pilotPassword123" }),
		});
		expect(pilotLogin.status).toBe(200);
		const { token: pilotToken } = await pilotLogin.json();

		// Non-admin user cannot access /api/admin/users (403)
		const forbiddenAdmin = await SELF.fetch("http://example.com/api/admin/users", {
			headers: { Authorization: `Bearer ${pilotToken}` },
		});
		expect(forbiddenAdmin.status).toBe(403);

		// Self-service rename via PATCH /api/user/username
		const selfRename = await SELF.fetch("http://example.com/api/user/username", {
			method: "PATCH",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${pilotToken}`,
			},
			body: JSON.stringify({ new_username: "captain_pilot" }),
		});
		expect(selfRename.status).toBe(200);

		// 6. Admin rejects and then deletes the user
		const rejectRes = await SELF.fetch("http://example.com/api/admin/users/captain_pilot", {
			method: "PATCH",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${adminToken}`,
			},
			body: JSON.stringify({ status: "rejected" }),
		});
		expect(rejectRes.status).toBe(200);

		const delUserRes = await SELF.fetch("http://example.com/api/admin/users/captain_pilot", {
			method: "DELETE",
			headers: { Authorization: `Bearer ${adminToken}` },
		});
		expect(delUserRes.status).toBe(200);
	});

	it("enrolls, verifies, enforces, and disables TOTP 2FA and WebAuthn passkeys", async () => {
		await env.DB.prepare("DELETE FROM users").run();
		await env.DB.prepare(
			"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'totpPassword123', 'admin', 'approved')"
		).run();

		const loginRes = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "CharlieM312", password: "totpPassword123" }),
		});
		const { token } = await loginRes.json();

		// 1. Setup TOTP -> generates pending secret
		const setupRes = await SELF.fetch("http://example.com/api/2fa/totp/setup", {
			method: "POST",
			headers: { Authorization: `Bearer ${token}` },
		});
		expect(setupRes.status).toBe(200);
		const setupData = await setupRes.json();
		expect(setupData.secret).toBeTruthy();
		expect(setupData.pending_verification).toBe(true);

		// Verify with wrong code fails (400)
		const badVerify = await SELF.fetch("http://example.com/api/2fa/totp/verify", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({ code: "000000" }),
		});
		expect(badVerify.status).toBe(400);

		// Verify with valid 6-digit TOTP code activates 2FA
		const validCode = await generateTotpCodeForTest(setupData.secret);
		const goodVerify = await SELF.fetch("http://example.com/api/2fa/totp/verify", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({ code: validCode }),
		});
		expect(goodVerify.status).toBe(200);

		// 2. Login without totp_code now returns 401 with requires_totp: true
		const missingTotpLogin = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "CharlieM312", password: "totpPassword123" }),
		});
		expect(missingTotpLogin.status).toBe(401);
		const missingTotpData = await missingTotpLogin.json();
		expect(missingTotpData.requires_totp).toBe(true);

		// Login with valid totp_code succeeds
		const totpLogin = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				username: "CharlieM312",
				password: "totpPassword123",
				totp_code: validCode,
			}),
		});
		expect(totpLogin.status).toBe(200);

		// 3. WebAuthn Passkey enrollment & ECDSA P-256 signature verification
		const regOptsRes = await SELF.fetch("http://example.com/api/webauthn/register-options", {
			method: "POST",
			headers: { Authorization: `Bearer ${token}`, Origin: "https://charlie-meader.com" },
		});
		expect(regOptsRes.status).toBe(200);
		const regOpts = await regOptsRes.json();
		expect(regOpts.rpId).toBe("charlie-meader.com");

		// Generate a real ECDSA P-256 keypair in Web Crypto
		const keyPair = await crypto.subtle.generateKey(
			{ name: "ECDSA", namedCurve: "P-256" },
			true,
			["sign", "verify"]
		);
		const spkiBuffer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
		const publicKeyBase64Url = bytesToBase64Url(new Uint8Array(spkiBuffer));
		const credentialId = "test-yubikey-cred-1";

		const regClientData = bytesToBase64Url(
			new TextEncoder().encode(
				JSON.stringify({
					type: "webauthn.create",
					challenge: regOpts.challenge,
					origin: "https://charlie-meader.com",
				})
			)
		);
		const regAuthData = await buildAuthenticatorData("charlie-meader.com", 1, true);

		const regVerifyRes = await SELF.fetch("http://example.com/api/webauthn/register-verify", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${token}`,
				Origin: "https://charlie-meader.com",
			},
			body: JSON.stringify({
				credential_id: credentialId,
				public_key: publicKeyBase64Url,
				client_data_json: regClientData,
				authenticator_data: bytesToBase64Url(regAuthData),
				label: "YubiKey 5C NFC",
			}),
		});
		expect(regVerifyRes.status).toBe(200);

		// Duplicate credential_id registration is rejected with 409 instead of overwriting key
		const regOptsDup = await (
			await SELF.fetch("http://example.com/api/webauthn/register-options", {
				method: "POST",
				headers: { Authorization: `Bearer ${token}`, Origin: "https://charlie-meader.com" },
			})
		).json();
		const dupCredRes = await SELF.fetch("http://example.com/api/webauthn/register-verify", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${token}`,
				Origin: "https://charlie-meader.com",
			},
			body: JSON.stringify({
				credential_id: credentialId,
				public_key: publicKeyBase64Url,
				authenticator_data: bytesToBase64Url(regAuthData),
				client_data_json: bytesToBase64Url(
					new TextEncoder().encode(
						JSON.stringify({
							type: "webauthn.create",
							challenge: regOptsDup.challenge,
							origin: "https://charlie-meader.com",
						})
					)
				),
			}),
		});
		expect(dupCredRes.status).toBe(409);

		// Edit passkey label
		const editKeyRes = await SELF.fetch("http://example.com/api/webauthn/edit-options", {
			method: "PATCH",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({ credential_id: credentialId, label: "Primary YubiKey" }),
		});
		expect(editKeyRes.status).toBe(200);

		// WebAuthn login flow: get challenge -> sign with ECDSA P-256 -> verify
		const loginOptsRes = await SELF.fetch("http://example.com/api/webauthn/login-options", {
			method: "POST",
			headers: { "Content-Type": "application/json", Origin: "https://charlie-meader.com" },
			body: JSON.stringify({ username: "CharlieM312" }),
		});
		expect(loginOptsRes.status).toBe(200);
		const loginOpts = await loginOptsRes.json();

		const authDataBytes = await buildAuthenticatorData("charlie-meader.com", 2, true);
		const clientDataBytes = new TextEncoder().encode(
			JSON.stringify({
				type: "webauthn.get",
				challenge: loginOpts.challenge,
				origin: "https://charlie-meader.com",
			})
		);
		const clientDataHash = new Uint8Array(
			await crypto.subtle.digest("SHA-256", clientDataBytes)
		);
		const signedData = new Uint8Array(authDataBytes.length + clientDataHash.length);
		signedData.set(authDataBytes, 0);
		signedData.set(clientDataHash, authDataBytes.length);

		const p1363Sig = new Uint8Array(
			await crypto.subtle.sign(
				{ name: "ECDSA", hash: "SHA-256" },
				keyPair.privateKey,
				signedData
			)
		);
		const derSig = p1363ToDerSignature(p1363Sig);

		const webauthnVerifyRes = await SELF.fetch("http://example.com/api/webauthn/login-verify", {
			method: "POST",
			headers: { "Content-Type": "application/json", Origin: "https://charlie-meader.com" },
			body: JSON.stringify({
				username: "CharlieM312",
				credential_id: credentialId,
				authenticator_data: bytesToBase64Url(authDataBytes),
				client_data_json: bytesToBase64Url(clientDataBytes),
				signature: bytesToBase64Url(derSig),
			}),
		});
		expect(webauthnVerifyRes.status).toBe(200);
		const webauthnLoginData = await webauthnVerifyRes.json();
		expect(webauthnLoginData.token).toBeTruthy();

		// Replayed / cloned signCount (<= 2) is rejected with 401
		const replayOpts = await (
			await SELF.fetch("http://example.com/api/webauthn/login-options", {
				method: "POST",
				headers: { "Content-Type": "application/json", Origin: "https://charlie-meader.com" },
				body: JSON.stringify({ username: "CharlieM312" }),
			})
		).json();
		const staleCountAuthData = await buildAuthenticatorData("charlie-meader.com", 2, true);
		const staleClientData = new TextEncoder().encode(
			JSON.stringify({
				type: "webauthn.get",
				challenge: replayOpts.challenge,
				origin: "https://charlie-meader.com",
			})
		);
		const staleHash = new Uint8Array(await crypto.subtle.digest("SHA-256", staleClientData));
		const staleSigned = new Uint8Array(staleCountAuthData.length + staleHash.length);
		staleSigned.set(staleCountAuthData, 0);
		staleSigned.set(staleHash, staleCountAuthData.length);
		const staleSig = p1363ToDerSignature(
			new Uint8Array(
				await crypto.subtle.sign(
					{ name: "ECDSA", hash: "SHA-256" },
					keyPair.privateKey,
					staleSigned
				)
			)
		);
		const clonedKeyRes = await SELF.fetch("http://example.com/api/webauthn/login-verify", {
			method: "POST",
			headers: { "Content-Type": "application/json", Origin: "https://charlie-meader.com" },
			body: JSON.stringify({
				username: "CharlieM312",
				credential_id: credentialId,
				authenticator_data: bytesToBase64Url(staleCountAuthData),
				client_data_json: bytesToBase64Url(staleClientData),
				signature: bytesToBase64Url(staleSig),
			}),
		});
		expect(clonedKeyRes.status).toBe(401);

		// 4. Disable TOTP and WebAuthn
		const delTotp = await SELF.fetch("http://example.com/api/2fa/totp", {
			method: "DELETE",
			headers: { Authorization: `Bearer ${token}` },
		});
		expect(delTotp.status).toBe(200);

		const delWebauthn = await SELF.fetch(
			`http://example.com/api/webauthn?credential_id=${credentialId}`,
			{
				method: "DELETE",
				headers: { Authorization: `Bearer ${token}` },
			}
		);
		expect(delWebauthn.status).toBe(200);
	});

	it("handles OAuth state generation, cryptographic OIDC id_token verification, pending queue, and account linking/unlinking", async () => {
		await env.DB.prepare("DELETE FROM user_oauth_accounts").run();
		await env.DB.prepare("DELETE FROM oauth_states").run();
		await env.DB.prepare("DELETE FROM users").run();
		await env.DB.prepare(
			"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'adminPass123', 'admin', 'approved')"
		).run();

		const oidc = await generateOidcSigningSetup();
		const testEnv = { ...env, OIDC_TEST_JWKS: oidc.jwks };
		const fetchWithOidcEnv = async (url, init) => {
			const ctx = createExecutionContext();
			const res = await worker.fetch(new Request(url, init), testEnv, ctx);
			await waitOnExecutionContext(ctx);
			return res;
		};

		const adminLogin = await fetchWithOidcEnv("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "CharlieM312", password: "adminPass123" }),
		});
		const { token: adminToken } = await adminLogin.json();

		// 1. Get OAuth providers & CSRF state
		const optsRes = await fetchWithOidcEnv(
			"http://example.com/api/oauth/providers?provider=google"
		);
		expect(optsRes.status).toBe(200);
		const optsData = await optsRes.json();
		expect(optsData.state).toBeTruthy();

		// Reject unverified client-supplied provider_user_id/email spoofing (400)
		const spoofState = (
			await (await fetchWithOidcEnv("http://example.com/api/oauth/providers?provider=github")).json()
		).state;
		const spoofRes = await fetchWithOidcEnv("http://example.com/api/oauth/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				provider: "github",
				state: spoofState,
				provider_user_id: "12345",
				email: "admin@example.com",
			}),
		});
		expect(spoofRes.status).toBe(400);

		// Reject tampered/unsigned JWT signature (401)
		const tamperedState = (
			await (await fetchWithOidcEnv("http://example.com/api/oauth/providers?provider=google")).json()
		).state;
		const validGoogleIdToken = await signOidcJwt(
			{
				iss: "https://accounts.google.com",
				aud: env.GOOGLE_CLIENT_ID,
				sub: "google-uid-999",
				email: "traveler@gmail.com",
				name: "Global Traveler",
				exp: Math.floor(Date.now() / 1000) + 3600,
			},
			oidc.privateKey,
			oidc.kid
		);
		const tamperedJwt = `${validGoogleIdToken.slice(0, -4)}AAAA`;
		const tamperedRes = await fetchWithOidcEnv("http://example.com/api/oauth/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				provider: "google",
				state: tamperedState,
				id_token: tamperedJwt,
			}),
		});
		expect(tamperedRes.status).toBe(401);

		// 2. New Google user signs in with a cryptographically signed OIDC id_token -> creates 'pending' user (202)
		const oauthLoginRes = await fetchWithOidcEnv("http://example.com/api/oauth/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				provider: "google",
				state: optsData.state,
				id_token: validGoogleIdToken,
			}),
		});
		expect(oauthLoginRes.status).toBe(202);
		const oauthPending = await oauthLoginRes.json();
		expect(oauthPending.pending_approval).toBe(true);

		// Replaying consumed CSRF state fails (401)
		const replayStateRes = await fetchWithOidcEnv("http://example.com/api/oauth/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				provider: "google",
				state: optsData.state,
				id_token: validGoogleIdToken,
			}),
		});
		expect(replayStateRes.status).toBe(401);

		// Admin approves the new OAuth user
		await fetchWithOidcEnv(`http://example.com/api/admin/users/${oauthPending.username}`, {
			method: "PATCH",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
			body: JSON.stringify({ status: "approved" }),
		});

		// OAuth provider MFA is trusted even when the user also has authenticator TOTP enabled.
		await env.DB.prepare("UPDATE users SET totp_secret = ? WHERE username = ?")
			.bind("JBSWY3DPEHPK3PXP", oauthPending.username)
			.run();

		// Subsequent OAuth login with fresh CSRF state issues a session token without a TOTP code (200)
		const secondState = (
			await (await fetchWithOidcEnv("http://example.com/api/oauth/providers?provider=google")).json()
		).state;
		const approvedOAuthLogin = await fetchWithOidcEnv("http://example.com/api/oauth/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({
				provider: "google",
				state: secondState,
				id_token: validGoogleIdToken,
			}),
		});
		expect(approvedOAuthLogin.status).toBe(200);
		const approvedOAuthData = await approvedOAuthLogin.json();
		expect(approvedOAuthData.token).toBeTruthy();

		// 3. Link & unlink a verified Microsoft OIDC account on the admin user
		const linkState = (
			await (await fetchWithOidcEnv("http://example.com/api/oauth/providers?provider=microsoft")).json()
		).state;
		const msIdToken = await signOidcJwt(
			{
				iss: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
				aud: env.MICROSOFT_CLIENT_ID,
				sub: "ms-oid-777",
				email: "charlie@outlook.com",
				name: "Charlie Outlook",
				exp: Math.floor(Date.now() / 1000) + 3600,
			},
			oidc.privateKey,
			oidc.kid
		);
		const linkRes = await fetchWithOidcEnv("http://example.com/api/oauth/link", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
			body: JSON.stringify({
				provider: "microsoft",
				state: linkState,
				id_token: msIdToken,
			}),
		});
		expect(linkRes.status).toBe(200);
		const linkData = await linkRes.json();
		expect(linkData.oauth_accounts.some((a) => a.provider === "microsoft")).toBe(true);

		const unlinkRes = await fetchWithOidcEnv(
			"http://example.com/api/oauth/link?provider=microsoft",
			{
				method: "DELETE",
				headers: { Authorization: `Bearer ${adminToken}` },
			}
		);
		expect(unlinkRes.status).toBe(200);
	});

	it("manages reference airports, logs single/batch/GPS visits, computes Haversine distances, and serves stats", async () => {
		await env.DB.prepare("DELETE FROM airport_visits").run();
		await env.DB.prepare("DELETE FROM airports").run();
		await env.DB.prepare("DELETE FROM users").run();
		await env.DB.prepare(
			"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'flightPass123', 'admin', 'approved')"
		).run();

		const loginRes = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "CharlieM312", password: "flightPass123" }),
		});
		const { token } = await loginRes.json();

		// 1. Seed airports via POST /api/airports
		const seedAirportsRes = await SELF.fetch("http://example.com/api/airports", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({
				airports: [
					{ iata_code: "LHR", name: "London Heathrow Airport", city: "London", country: "United Kingdom", latitude: 51.47, longitude: -0.4543 },
					{ iata_code: "HAM", name: "Hamburg Airport", city: "Hamburg", country: "Germany", latitude: 53.6304, longitude: 9.9882 },
					{ iata_code: "LTN", name: "London Luton Airport", city: "London", country: "United Kingdom", latitude: 51.8747, longitude: -0.3683 },
					{ iata_code: "AMS", name: "Amsterdam Airport Schiphol", city: "Amsterdam", country: "Netherlands", latitude: 52.3086, longitude: 4.7639 },
				],
			}),
		});
		expect(seedAirportsRes.status).toBe(200);

		// 2. Query airports by code, search, and GPS coordinates
		const codeLookup = await SELF.fetch("http://example.com/api/airports?code=LHR");
		expect(codeLookup.status).toBe(200);
		expect((await codeLookup.json())[0].iata_code).toBe("LHR");

		const searchLookup = await SELF.fetch("http://example.com/api/airports?search=Hamburg");
		expect(searchLookup.status).toBe(200);
		expect((await searchLookup.json())[0].iata_code).toBe("HAM");

		const gpsLookup = await SELF.fetch("http://example.com/api/airports?lat=51.47&lon=-0.45&limit=2");
		expect(gpsLookup.status).toBe(200);
		const gpsAirports = await gpsLookup.json();
		expect(gpsAirports[0].iata_code).toBe("LHR");
		expect(gpsAirports[0].distance_from_location_km).toBeLessThan(5);

		// 3. Log a single visit with origin_iata (LHR -> HAM)
		const visitRes = await SELF.fetch("http://example.com/api/visits", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({
				iata_code: "HAM",
				origin_iata: "LHR",
				visit_date: "2026-09-15",
				flight_number: "BA968",
				notes: "First flight",
			}),
		});
		expect(visitRes.status).toBe(200);
		const visitData = await visitRes.json();
		expect(visitData.distance_km).toBeGreaterThan(700);

		// 4. One-tap GPS check-in with auto_origin: true (at AMS, auto-detects previous airport HAM as origin!)
		const gpsVisitRes = await SELF.fetch("http://example.com/api/visits", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({
				latitude: 52.3086,
				longitude: 4.7639,
				auto_origin: true,
				notes: "GPS check-in at Schiphol",
			}),
		});
		expect(gpsVisitRes.status).toBe(200);
		const gpsVisitData = await gpsVisitRes.json();
		expect(gpsVisitData.iata_code).toBe("AMS");
		expect(gpsVisitData.origin_iata).toBe("HAM");
		expect(gpsVisitData.detected_from_gps).toBe(true);

		// 5. Batch insert visits via POST /api/visits/batch
		const batchRes = await SELF.fetch("http://example.com/api/visits/batch", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({
				visits: [
					{ iata_code: "LHR", origin_iata: "AMS", visit_date: "2026-10-01", flight_number: "KL1001" },
				],
			}),
		});
		expect(batchRes.status).toBe(200);

		// 6. Edit a visit via PATCH /api/visits/:id
		const patchRes = await SELF.fetch(`http://example.com/api/visits/${visitData.id}`, {
			method: "PATCH",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({
				notes: "Updated flight notes",
				origin_iata: "LTN",
			}),
		});
		expect(patchRes.status).toBe(200);

		// 7. Read visits, visited airports, flight history lookup, and travel stats
		const listVisits = await SELF.fetch("http://example.com/api/visits?username=CharlieM312");
		expect(listVisits.status).toBe(200);
		expect((await listVisits.json()).length).toBe(3);

		const distinctAirports = await SELF.fetch(
			"http://example.com/api/visits/airports?username=CharlieM312&distinct=true"
		);
		expect(distinctAirports.status).toBe(200);
		expect((await distinctAirports.json()).length).toBe(3);

		const statsRes = await SELF.fetch("http://example.com/api/stats?username=CharlieM312");
		expect(statsRes.status).toBe(200);
		const statsData = await statsRes.json();
		expect(statsData.total_visits).toBe(3);
		expect(statsData.unique_airports).toBe(3);
		expect(statsData.total_distance_km).toBeGreaterThan(1000);

		// 8. Delete visit via DELETE /api/visits/:id
		const delVisitRes = await SELF.fetch(`http://example.com/api/visits/${visitData.id}`, {
			method: "DELETE",
			headers: { Authorization: `Bearer ${token}` },
		});
		expect(delVisitRes.status).toBe(200);
	});

	it("enforces visit ownership (IDOR prevention), admin-only airport upserts, and least-privilege API key scopes", async () => {
		await env.DB.prepare("DELETE FROM airport_visits").run();
		await env.DB.prepare("DELETE FROM airports").run();
		await env.DB.prepare("DELETE FROM user_api_keys").run();
		await env.DB.prepare("DELETE FROM users").run();

		await env.DB.batch([
			env.DB.prepare(
				"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'adminPass123', 'admin', 'approved')"
			),
			env.DB.prepare(
				"INSERT INTO users (username, password, role, status) VALUES ('alice', 'alicePass123', 'user', 'approved')"
			),
			env.DB.prepare(
				"INSERT INTO users (username, password, role, status) VALUES ('bob', 'bobPass123', 'user', 'approved')"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('LHR', 'London Heathrow', 'London', 'UK', 51.47, -0.4543)"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('JFK', 'JFK International', 'New York', 'USA', 40.6413, -73.7781)"
			),
		]);

		const aliceLogin = await (
			await SELF.fetch("http://example.com/api/login", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ username: "alice", password: "alicePass123" }),
			})
		).json();
		const bobLogin = await (
			await SELF.fetch("http://example.com/api/login", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ username: "bob", password: "bobPass123" }),
			})
		).json();
		const adminLogin = await (
			await SELF.fetch("http://example.com/api/login", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ username: "CharlieM312", password: "adminPass123" }),
			})
		).json();

		// Non-admin user cannot overwrite global airports table (403)
		const nonAdminAirportRes = await SELF.fetch("http://example.com/api/airports", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${aliceLogin.token}`,
			},
			body: JSON.stringify({
				iata_code: "LHR",
				name: "Tampered Name",
				latitude: 0,
				longitude: 0,
			}),
		});
		expect(nonAdminAirportRes.status).toBe(403);

		// Alice logs a visit
		const aliceVisit = await (
			await SELF.fetch("http://example.com/api/visits", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Authorization: `Bearer ${aliceLogin.token}`,
				},
				body: JSON.stringify({ iata_code: "LHR", visit_date: "2026-06-01", notes: "Alice trip" }),
			})
		).json();
		expect(aliceVisit.id).toBeTruthy();

		// Bob cannot PATCH or DELETE Alice's visit (403 Forbidden)
		const bobPatchAlice = await SELF.fetch(`http://example.com/api/visits/${aliceVisit.id}`, {
			method: "PATCH",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${bobLogin.token}`,
			},
			body: JSON.stringify({ notes: "Hijacked by Bob" }),
		});
		expect(bobPatchAlice.status).toBe(403);

		const bobDeleteAlice = await SELF.fetch(`http://example.com/api/visits/${aliceVisit.id}`, {
			method: "DELETE",
			headers: { Authorization: `Bearer ${bobLogin.token}` },
		});
		expect(bobDeleteAlice.status).toBe(403);

		// Default Personal Access Token (`atk_...`) has `visits:write` + `account:read`, NOT `account:write` or `admin`
		const adminKeyCreate = await (
			await SELF.fetch("http://example.com/api/api-keys", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Authorization: `Bearer ${adminLogin.token}`,
				},
				body: JSON.stringify({ label: "Shortcut Key" }),
			})
		).json();
		const defaultAtk = adminKeyCreate.api_key;
		expect(adminKeyCreate.key.scopes).toEqual(["visits:write", "account:read"]);

		// Default `atk_...` CANNOT change password, disable 2FA, mint API keys, or access /api/admin/users (403)
		const atkPwRes = await SELF.fetch("http://example.com/api/user/password", {
			method: "PATCH",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${defaultAtk}` },
			body: JSON.stringify({ current_password: "adminPass123", new_password: "NewPassword123!" }),
		});
		expect(atkPwRes.status).toBe(403);

		const atk2faRes = await SELF.fetch("http://example.com/api/2fa", {
			method: "DELETE",
			headers: { Authorization: `Bearer ${defaultAtk}` },
		});
		expect(atk2faRes.status).toBe(403);

		const atkAdminRes = await SELF.fetch("http://example.com/api/admin/users", {
			headers: { Authorization: `Bearer ${defaultAtk}` },
		});
		expect(atkAdminRes.status).toBe(403);

		// Default `atk_...` CAN log visits via POST /api/visits
		const atkVisitRes = await SELF.fetch("http://example.com/api/visits", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${defaultAtk}` },
			body: JSON.stringify({ iata_code: "JFK", visit_date: "2026-06-02" }),
		});
		expect(atkVisitRes.status).toBe(200);
	});

	it("supports keyset cursor pagination on same-day flights, validates inputs, handles malformed JSON as 400, and returns 404 on unknown routes", async () => {
		await env.DB.prepare("DELETE FROM airport_visits").run();
		await env.DB.prepare("DELETE FROM airports").run();
		await env.DB.prepare("DELETE FROM users").run();

		await env.DB.batch([
			env.DB.prepare(
				"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'pass12345', 'admin', 'approved')"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('LHR', 'Heathrow', 'London', 'UK', 51.47, -0.4543)"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('AMS', 'Schiphol', 'Amsterdam', 'NL', 52.3086, 4.7639)"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('FRA', 'Frankfurt', 'Frankfurt', 'DE', 50.0333, 8.5706)"
			),
		]);

		const { token } = await (
			await SELF.fetch("http://example.com/api/login", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ username: "CharlieM312", password: "pass12345" }),
			})
		).json();

		// Log 3 connecting flights on the EXACT SAME DATE (2026-08-10)
		await SELF.fetch("http://example.com/api/visits/batch", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({
				visits: [
					{ iata_code: "LHR", visit_date: "2026-08-10", notes: "Leg 1" },
					{ iata_code: "AMS", visit_date: "2026-08-10", notes: "Leg 2" },
					{ iata_code: "FRA", visit_date: "2026-08-10", notes: "Leg 3" },
				],
			}),
		});

		// Authenticated Page 1 (limit=2) returns 2 rows with visit_date + compound x-next-cursor (`2026-08-10:<id>`)
		const page1Res = await SELF.fetch(
			"http://example.com/api/visits?username=CharlieM312&limit=2",
			{ headers: { Authorization: `Bearer ${token}` } }
		);
		expect(page1Res.status).toBe(200);
		const page1 = await page1Res.json();
		expect(page1.length).toBe(2);
		expect(page1[0].visit_date).toBe("2026-08-10");
		const nextCursor = page1Res.headers.get("x-next-cursor");
		expect(nextCursor).toMatch(/^2026-08-10:\d+$/);

		// Authenticated Page 2 using compound cursor returns the remaining 1 flight from the same date!
		const page2Res = await SELF.fetch(
			`http://example.com/api/visits?username=CharlieM312&limit=2&before=${encodeURIComponent(nextCursor)}`,
			{ headers: { Authorization: `Bearer ${token}` } }
		);
		expect(page2Res.status).toBe(200);
		const page2 = await page2Res.json();
		expect(page2.length).toBe(1);
		expect(page2[0].id).not.toBe(page1[0].id);
		expect(page2[0].id).not.toBe(page1[1].id);

		// Unauthenticated Page 1 (limit=2) hides visit_date (`null`) and emits an ID-only x-next-cursor (`<id>`)
		const anonPage1Res = await SELF.fetch(
			"http://example.com/api/visits?username=CharlieM312&limit=2"
		);
		expect(anonPage1Res.status).toBe(200);
		const anonPage1 = await anonPage1Res.json();
		expect(anonPage1.length).toBe(2);
		expect(anonPage1[0].visit_date).toBeNull();
		const anonCursor = anonPage1Res.headers.get("x-next-cursor");
		expect(anonCursor).toMatch(/^\d+$/);

		// Unauthenticated Page 2 paginates via ID cursor, while date-based `before` probing is rejected with 401
		const anonPage2Res = await SELF.fetch(
			`http://example.com/api/visits?username=CharlieM312&limit=2&before=${encodeURIComponent(anonCursor)}`
		);
		expect(anonPage2Res.status).toBe(200);
		expect((await anonPage2Res.json()).length).toBe(1);

		const anonDateProbeRes = await SELF.fetch(
			"http://example.com/api/visits?username=CharlieM312&before=2026-08-10"
		);
		expect(anonDateProbeRes.status).toBe(401);

		// Deleting a visit immediately invalidates parameterized `?username=...&limit=2` edge cache
		await SELF.fetch(`http://example.com/api/visits/${page1[0].id}`, {
			method: "DELETE",
			headers: { Authorization: `Bearer ${token}` },
		});
		const afterDeleteRes = await SELF.fetch(
			"http://example.com/api/visits?username=CharlieM312&limit=2"
		);
		const afterDeleteRows = await afterDeleteRes.json();
		expect(afterDeleteRows.some((r) => r.id === page1[0].id)).toBe(false);

		// Root /api and /api/ return 200 welcome message; /api/health returns 200 JSON; unknown /api/* returns 404 JSON
		const apiRootRes = await SELF.fetch("http://example.com/api");
		expect(apiRootRes.status).toBe(200);
		expect(await apiRootRes.text()).toContain("Airport Tracker API is running");

		const apiRootSlashRes = await SELF.fetch("http://example.com/api/");
		expect(apiRootSlashRes.status).toBe(200);

		const healthRes = await SELF.fetch("http://example.com/api/health");
		expect(healthRes.status).toBe(200);
		expect((await healthRes.json()).status).toBe("ok");

		const unknownRoute = await SELF.fetch("http://example.com/api/does-not-exist");
		expect(unknownRoute.status).toBe(404);

		// Malformed JSON returns 400 (not 500)
		const badJsonRes = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: "{ invalid json",
		});
		expect(badJsonRes.status).toBe(400);

		// Input validation: invalid calendar date (Feb 30) and out-of-bounds GPS coordinates return 400
		const badDateRes = await SELF.fetch("http://example.com/api/visits", {
			method: "POST",
			headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
			body: JSON.stringify({ iata_code: "LHR", visit_date: "2026-02-30" }),
		});
		expect(badDateRes.status).toBe(400);

		const badCoordsRes = await SELF.fetch("http://example.com/api/airports?lat=99&lon=200");
		expect(badCoordsRes.status).toBe(400);
	});

	it("applies real D1 migrations from migrations/*.sql and enforces no-store, nosniff, and CORS Origin allowlisting", async () => {
		// 1. Verify real SQL migrations (0001..0008) were applied via applyD1Migrations
		const { results: appliedMigrations } = await env.DB.prepare(
			"SELECT name FROM d1_migrations ORDER BY id ASC"
		).all();
		expect(appliedMigrations.map((m) => m.name)).toEqual([
			"0001_init.sql",
			"0002_add_indexes.sql",
			"0003_users_and_sessions.sql",
			"0004_airports_and_flights.sql",
			"0005_2fa_and_webauthn.sql",
			"0006_oauth_and_admin_approval.sql",
			"0007_security_hardening.sql",
			"0008_api_hardening_and_indexes.sql",
			"0009_security_audit_fixes.sql",
		]);

		// Seeded airports from 0004_airports_and_flights.sql exist out of the box
		const seededLhr = await env.DB.prepare(
			"SELECT iata_code, city FROM airports WHERE iata_code = 'LHR'"
		).first();
		expect(seededLhr?.city).toBe("London");

		// 2. Public GET routes retain wildcard CORS and edge Cache-Control + X-Content-Type-Options: nosniff
		const publicGet = await SELF.fetch("http://example.com/api/airports?code=LHR", {
			headers: { Origin: "https://external-portfolio.example" },
		});
		expect(publicGet.status).toBe(200);
		expect(publicGet.headers.get("Access-Control-Allow-Origin")).toBe("*");
		expect(publicGet.headers.get("X-Content-Type-Options")).toBe("nosniff");
		expect(publicGet.headers.get("Cache-Control")).toContain("public");

		// 3. Auth/mutation endpoints set Cache-Control: no-store + nosniff and omit wildcard CORS when no Origin is sent
		const nonBrowserAuth = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ username: "nobody", password: "wrong" }),
		});
		expect(nonBrowserAuth.status).toBe(401);
		expect(nonBrowserAuth.headers.get("Cache-Control")).toBe("no-store");
		expect(nonBrowserAuth.headers.get("X-Content-Type-Options")).toBe("nosniff");
		expect(nonBrowserAuth.headers.get("Access-Control-Allow-Origin")).toBeNull();

		// 4. Allowed browser Origin (production domain & localhost) echoes Origin + Vary: Origin on preflight & auth calls
		const allowedPreflight = await SELF.fetch("http://example.com/api/login", {
			method: "OPTIONS",
			headers: {
				Origin: "https://charlie-meader.com",
				"Access-Control-Request-Method": "POST",
				"Access-Control-Request-Headers": "Content-Type, Authorization",
			},
		});
		expect(allowedPreflight.status).toBe(204);
		expect(allowedPreflight.headers.get("Access-Control-Allow-Origin")).toBe(
			"https://charlie-meader.com"
		);
		expect(allowedPreflight.headers.get("Vary")).toBe("Origin");

		// 4. Localhost Origin is blocked against non-loopback production hosts by default,
		//    but allowed when the Worker itself is running on loopback (`wrangler dev`)
		const blockedProdLocalhost = await SELF.fetch("https://charlie-meader.com/api/login", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Origin: "http://localhost:5173",
				"CF-Connecting-IP": "203.0.113.10",
			},
			body: JSON.stringify({ username: "nobody", password: "wrong" }),
		});
		expect(blockedProdLocalhost.status).toBe(403);
		expect(blockedProdLocalhost.headers.get("Access-Control-Allow-Origin")).toBeNull();

		const allowedLocalDevLogin = await SELF.fetch("http://localhost:8787/api/login", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Origin: "http://localhost:5173",
				"CF-Connecting-IP": "127.0.0.1",
			},
			body: JSON.stringify({ username: "nobody", password: "wrong" }),
		});
		expect(allowedLocalDevLogin.status).toBe(401);
		expect(allowedLocalDevLogin.headers.get("Access-Control-Allow-Origin")).toBe(
			"http://localhost:5173"
		);
		expect(allowedLocalDevLogin.headers.get("Vary")).toBe("Origin");
		expect(allowedLocalDevLogin.headers.get("Cache-Control")).toBe("no-store");

		// 5. Untrusted browser Origin is blocked with 403 on both OPTIONS preflight and POST auth/write requests
		const evilPreflight = await SELF.fetch("http://example.com/api/login", {
			method: "OPTIONS",
			headers: {
				Origin: "https://evil-attacker.example",
				"Access-Control-Request-Method": "POST",
			},
		});
		expect(evilPreflight.status).toBe(403);
		expect(evilPreflight.headers.get("Access-Control-Allow-Origin")).toBeNull();

		const evilLogin = await SELF.fetch("http://example.com/api/login", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Origin: "https://evil-attacker.example",
			},
			body: JSON.stringify({ username: "CharlieM312", password: "password123" }),
		});
		expect(evilLogin.status).toBe(403);
		expect(evilLogin.headers.get("Access-Control-Allow-Origin")).toBeNull();
	});

	it("enforces security audit fixes: session revocation, hashed tokens, TOTP replay defense, WebAuthn UV & lockout isolation, OIDC audience/nonce/email checks, and payload limits", async () => {
		await env.DB.prepare("DELETE FROM webauthn_challenges").run();
		await env.DB.prepare("DELETE FROM user_sessions").run();
		await env.DB.prepare("DELETE FROM user_api_keys").run();
		await env.DB.prepare("DELETE FROM user_passkeys").run();
		await env.DB.prepare("DELETE FROM user_oauth_accounts").run();
		await env.DB.prepare("DELETE FROM oauth_states").run();
		await env.DB.prepare("DELETE FROM users").run();

		await env.DB.prepare(
			"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'AuditSecurePass123!', 'admin', 'approved')"
		).run();

		const ipHeaders = {
			"Content-Type": "application/json",
			"CF-Connecting-IP": "203.0.113.77",
		};

		// 1. HTTPS login issues HttpOnly __Host-atk_session cookie, stores SHA-256 hashed session token, and sets HSTS/CSP/XFO headers
		const devA = await SELF.fetch("https://charlie-meader.com/api/login", {
			method: "POST",
			headers: ipHeaders,
			body: JSON.stringify({ username: "CharlieM312", password: "AuditSecurePass123!" }),
		});
		expect(devA.status).toBe(200);
		expect(devA.headers.get("Strict-Transport-Security")).toContain("max-age=63072000");
		expect(devA.headers.get("X-Frame-Options")).toBe("DENY");
		expect(devA.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
		expect(devA.headers.get("Set-Cookie")).toContain("__Host-atk_session=");
		expect(devA.headers.get("Set-Cookie")).toContain("HttpOnly");
		const { token: tokenA } = await devA.json();

		const devB = await SELF.fetch("https://charlie-meader.com/api/login", {
			method: "POST",
			headers: ipHeaders,
			body: JSON.stringify({ username: "CharlieM312", password: "AuditSecurePass123!" }),
		});
		const { token: tokenB } = await devB.json();

		// Verify raw token is NOT stored in user_sessions or users.session_token
		const rawStored = await env.DB.prepare(
			"SELECT token FROM user_sessions WHERE token = ? OR token = ?"
		)
			.bind(tokenA, tokenB)
			.first();
		expect(rawStored).toBeNull();
		const userRowCheck = await env.DB.prepare(
			"SELECT session_token FROM users WHERE username = 'CharlieM312'"
		).first();
		expect(userRowCheck.session_token).toBeNull();

		// Revoking the most recent session (tokenB) from Device A immediately invalidates tokenB (F-01 regression test)
		const revokeOthers = await SELF.fetch(
			"https://charlie-meader.com/api/sessions?all_others=true",
			{
				method: "DELETE",
				headers: { Authorization: `Bearer ${tokenA}`, "CF-Connecting-IP": "203.0.113.77" },
			}
		);
		expect(revokeOthers.status).toBe(200);

		const useRevokedB = await SELF.fetch("https://charlie-meader.com/api/2fa/status", {
			headers: { Authorization: `Bearer ${tokenB}` },
		});
		expect(useRevokedB.status).toBe(401);

		// 2. Step-up re-authentication required to mint an `admin`-scoped API key (F-06)
		const noStepUpAdminKey = await SELF.fetch("https://charlie-meader.com/api/api-keys", {
			method: "POST",
			headers: { ...ipHeaders, Authorization: `Bearer ${tokenA}` },
			body: JSON.stringify({ label: "Backdoor Key", scopes: ["admin"] }),
		});
		expect(noStepUpAdminKey.status).toBe(401);

		const stepUpAdminKey = await SELF.fetch("https://charlie-meader.com/api/api-keys", {
			method: "POST",
			headers: { ...ipHeaders, Authorization: `Bearer ${tokenA}` },
			body: JSON.stringify({
				label: "Verified Admin Key",
				scopes: ["admin"],
				current_password: "AuditSecurePass123!",
			}),
		});
		expect(stepUpAdminKey.status).toBe(201);
		const { api_key: adminAtk } = await stepUpAdminKey.json();

		// Even an `admin`-scoped API key cannot mint new API keys or disable 2FA (requires interactive session)
		const atkMintKey = await SELF.fetch("https://charlie-meader.com/api/api-keys", {
			method: "POST",
			headers: { ...ipHeaders, Authorization: `Bearer ${adminAtk}` },
			body: JSON.stringify({ label: "Chained Key" }),
		});
		expect(atkMintKey.status).toBe(403);

		// 3. TOTP 6-digit code replay within the same 30s window is blocked (F-06)
		const totpSetup = await (
			await SELF.fetch("https://charlie-meader.com/api/2fa/totp/setup", {
				method: "POST",
				headers: { Authorization: `Bearer ${tokenA}` },
			})
		).json();
		const otpCode = await generateTotpCodeForTest(totpSetup.secret);
		const totpActivate = await SELF.fetch("https://charlie-meader.com/api/2fa/totp/verify", {
			method: "POST",
			headers: { ...ipHeaders, Authorization: `Bearer ${tokenA}` },
			body: JSON.stringify({ code: otpCode }),
		});
		expect(totpActivate.status).toBe(200);

		const firstTotpLogin = await SELF.fetch("https://charlie-meader.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.78" },
			body: JSON.stringify({
				username: "CharlieM312",
				password: "AuditSecurePass123!",
				totp_code: otpCode,
			}),
		});
		expect(firstTotpLogin.status).toBe(200);

		// Replaying the exact same OTP code on a second login attempt is rejected with 401
		const replayedTotpLogin = await SELF.fetch("https://charlie-meader.com/api/login", {
			method: "POST",
			headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.78" },
			body: JSON.stringify({
				username: "CharlieM312",
				password: "AuditSecurePass123!",
				totp_code: otpCode,
			}),
		});
		expect(replayedTotpLogin.status).toBe(401);

		// Disable TOTP for WebAuthn & lockout isolation test
		await SELF.fetch("https://charlie-meader.com/api/2fa/totp", {
			method: "DELETE",
			headers: { Authorization: `Bearer ${tokenA}` },
		});

		// 4. WebAuthn requires User Verification (UV) for passwordless login AND remains usable during password brute-force lockout (F-02, F-07)
		const regOpts = await (
			await SELF.fetch("https://charlie-meader.com/api/webauthn/register-options", {
				method: "POST",
				headers: { Authorization: `Bearer ${tokenA}`, Origin: "https://charlie-meader.com" },
			})
		).json();
		const keyPair = await crypto.subtle.generateKey(
			{ name: "ECDSA", namedCurve: "P-256" },
			true,
			["sign", "verify"]
		);
		const spkiB64 = bytesToBase64Url(
			new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey))
		);
		const regAuth = await buildAuthenticatorData("charlie-meader.com", 1, true, true);
		const regRes = await SELF.fetch("https://charlie-meader.com/api/webauthn/register-verify", {
			method: "POST",
			headers: {
				...ipHeaders,
				Authorization: `Bearer ${tokenA}`,
				Origin: "https://charlie-meader.com",
			},
			body: JSON.stringify({
				credential_id: "audit-passkey-1",
				public_key: spkiB64,
				authenticator_data: bytesToBase64Url(regAuth),
				client_data_json: bytesToBase64Url(
					new TextEncoder().encode(
						JSON.stringify({
							type: "webauthn.create",
							challenge: regOpts.challenge,
							origin: "https://charlie-meader.com",
						})
					)
				),
			}),
		});
		expect(regRes.status).toBe(200);

		// Trigger password brute-force lockout (replayedTotpLogin above was failure #1, so 4 more bad passwords reach 5 -> 429)
		// and verify 401 responses do not leak `remaining_attempts` for username enumeration
		for (let i = 0; i < 4; i++) {
			const badPw = await SELF.fetch("https://charlie-meader.com/api/login", {
				method: "POST",
				headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.79" },
				body: JSON.stringify({ username: "CharlieM312", password: "WrongPassword!" }),
			});
			if (i < 3) {
				expect(badPw.status).toBe(401);
				const errBody = await badPw.json();
				expect(errBody.remaining_attempts).toBeUndefined();
			} else {
				expect(badPw.status).toBe(429);
			}
		}

		// Two concurrent WebAuthn login-options requests do NOT overwrite each other, and UP-only (no UV, no password) is rejected (401)
		const loginOpt1 = await (
			await SELF.fetch("https://charlie-meader.com/api/webauthn/login-options", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Origin: "https://charlie-meader.com",
					"CF-Connecting-IP": "203.0.113.80",
				},
				body: JSON.stringify({ username: "CharlieM312" }),
			})
		).json();
		const loginOpt2 = await (
			await SELF.fetch("https://charlie-meader.com/api/webauthn/login-options", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					Origin: "https://charlie-meader.com",
					"CF-Connecting-IP": "203.0.113.80",
				},
				body: JSON.stringify({ username: "CharlieM312" }),
			})
		).json();

		// Attempt loginOpt2 WITHOUT UV flag (userVerified = false) -> rejected with 401
		const noUvAuth = await buildAuthenticatorData("charlie-meader.com", 2, true, false);
		const noUvClient = new TextEncoder().encode(
			JSON.stringify({
				type: "webauthn.get",
				challenge: loginOpt2.challenge,
				origin: "https://charlie-meader.com",
			})
		);
		const noUvHash = new Uint8Array(await crypto.subtle.digest("SHA-256", noUvClient));
		const noUvSigned = new Uint8Array(noUvAuth.length + noUvHash.length);
		noUvSigned.set(noUvAuth, 0);
		noUvSigned.set(noUvHash, noUvAuth.length);
		const noUvSig = p1363ToDerSignature(
			new Uint8Array(
				await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, noUvSigned)
			)
		);
		const noUvRes = await SELF.fetch("https://charlie-meader.com/api/webauthn/login-verify", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Origin: "https://charlie-meader.com",
				"CF-Connecting-IP": "203.0.113.80",
			},
			body: JSON.stringify({
				username: "CharlieM312",
				credential_id: "audit-passkey-1",
				authenticator_data: bytesToBase64Url(noUvAuth),
				client_data_json: bytesToBase64Url(noUvClient),
				signature: bytesToBase64Url(noUvSig),
			}),
		});
		expect(noUvRes.status).toBe(401);

		// Earlier loginOpt1 STILL works (not overwritten!) with UV = true EVEN WHILE password login is locked out!
		const uvAuth = await buildAuthenticatorData("charlie-meader.com", 3, true, true);
		const uvClient = new TextEncoder().encode(
			JSON.stringify({
				type: "webauthn.get",
				challenge: loginOpt1.challenge,
				origin: "https://charlie-meader.com",
			})
		);
		const uvHash = new Uint8Array(await crypto.subtle.digest("SHA-256", uvClient));
		const uvSigned = new Uint8Array(uvAuth.length + uvHash.length);
		uvSigned.set(uvAuth, 0);
		uvSigned.set(uvHash, uvAuth.length);
		const uvSig = p1363ToDerSignature(
			new Uint8Array(
				await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, uvSigned)
			)
		);
		const uvRes = await SELF.fetch("https://charlie-meader.com/api/webauthn/login-verify", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Origin: "https://charlie-meader.com",
				"CF-Connecting-IP": "203.0.113.80",
			},
			body: JSON.stringify({
				username: "CharlieM312",
				credential_id: "audit-passkey-1",
				authenticator_data: bytesToBase64Url(uvAuth),
				client_data_json: bytesToBase64Url(uvClient),
				signature: bytesToBase64Url(uvSig),
			}),
		});
		expect(uvRes.status).toBe(200);

		// 5. OIDC fails closed when APPLE_CLIENT_ID is unconfigured (503), rejects email_verified: false (401), and rejects untrusted redirect_uri (400)
		const badRedirectOpts = await SELF.fetch(
			"https://charlie-meader.com/api/oauth/options?provider=google&redirect_uri=https://evil.example/cb",
			{ headers: { "CF-Connecting-IP": "203.0.113.81" } }
		);
		expect(badRedirectOpts.status).toBe(400);

		const oidc = await generateOidcSigningSetup("audit-oidc-kid");
		const oidcEnv = { ...env, OIDC_TEST_JWKS: oidc.jwks };
		const callOidc = async (reqUrl, init) => {
			const ctx = createExecutionContext();
			const res = await worker.fetch(new Request(reqUrl, init), oidcEnv, ctx);
			await waitOnExecutionContext(ctx);
			return res;
		};

		const appleOpts = await (
			await callOidc("https://charlie-meader.com/api/oauth/options?provider=apple", {
				headers: { "CF-Connecting-IP": "203.0.113.81" },
			})
		).json();
		const appleJwt = await signOidcJwt(
			{
				iss: "https://appleid.apple.com",
				aud: "com.some.other.app",
				sub: "apple-user-1",
				exp: Math.floor(Date.now() / 1000) + 3600,
			},
			oidc.privateKey,
			oidc.kid
		);
		const appleRes = await callOidc("https://charlie-meader.com/api/oauth/login", {
			method: "POST",
			headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.81" },
			body: JSON.stringify({ provider: "apple", state: appleOpts.state, id_token: appleJwt }),
		});
		expect(appleRes.status).toBe(503);

		const googleOpts = await (
			await callOidc("https://charlie-meader.com/api/oauth/options?provider=google", {
				headers: { "CF-Connecting-IP": "203.0.113.81" },
			})
		).json();
		const unverifiedEmailJwt = await signOidcJwt(
			{
				iss: "https://accounts.google.com",
				aud: env.GOOGLE_CLIENT_ID,
				sub: "google-unverified-1",
				email: "spoof@example.com",
				email_verified: false,
				nonce: googleOpts.nonce,
				exp: Math.floor(Date.now() / 1000) + 3600,
			},
			oidc.privateKey,
			oidc.kid
		);
		const unverifiedRes = await callOidc("https://charlie-meader.com/api/oauth/login", {
			method: "POST",
			headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.81" },
			body: JSON.stringify({
				provider: "google",
				state: googleOpts.state,
				id_token: unverifiedEmailJwt,
			}),
		});
		expect(unverifiedRes.status).toBe(401);

		// 6. Malformed x-d1-bookmark returns 400 and oversized JSON payload (>256 KB) returns 413
		const badBookmarkRes = await SELF.fetch("https://charlie-meader.com/api/health", {
			headers: { "x-d1-bookmark": "invalid bookmark with spaces & $pecial!" },
		});
		expect(badBookmarkRes.status).toBe(400);

		const hugePayload = JSON.stringify({ notes: "A".repeat(270 * 1024) });
		const oversizedRes = await SELF.fetch("https://charlie-meader.com/api/visits", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${tokenA}`,
			},
			body: hugePayload,
		});
		expect(oversizedRes.status).toBe(413);
	});

	it("bypasses edge cache on Cache-Control/x-d1-bookmark/_t, synchronously invalidates visit caches on mutations, and syncs destination_iata on PATCH /api/visits", async () => {
		await env.DB.prepare("DELETE FROM airport_visits").run();
		await env.DB.prepare("DELETE FROM airports").run();
		await env.DB.prepare("DELETE FROM users").run();

		await env.DB.batch([
			env.DB.prepare(
				"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'CacheFixPass123!', 'admin', 'approved')"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('LHR', 'London Heathrow', 'London', 'UK', 51.47, -0.4543)"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('HAM', 'Hamburg Airport', 'Hamburg', 'DE', 53.6304, 9.9882)"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('FRA', 'Frankfurt Airport', 'Frankfurt', 'DE', 50.0333, 8.5706)"
			),
		]);

		const loginRes = await SELF.fetch("https://charlie-meader.com/api/login", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				"CF-Connecting-IP": "203.0.113.99",
			},
			body: JSON.stringify({ username: "CharlieM312", password: "CacheFixPass123!" }),
		});
		expect(loginRes.status).toBe(200);
		const { token } = await loginRes.json();

		// 1. Create initial visit LHR -> HAM (iata_code = HAM, destination_iata = HAM)
		const createRes = await SELF.fetch("https://charlie-meader.com/api/visits", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${token}`,
			},
			body: JSON.stringify({
				iata_code: "HAM",
				origin_iata: "LHR",
				visit_date: "2026-12-20",
			}),
		});
		expect(createRes.status).toBe(200);
		const createdVisit = await createRes.json();
		expect(createdVisit.iata_code).toBe("HAM");
		expect(createdVisit.destination_iata).toBe("HAM");
		const initialDistanceKm = createdVisit.distance_km;

		// Warm edge caches for /api/visits, /api/visits/airports?distinct=true, and /api/stats
		const warmVisits = await SELF.fetch(
			"https://charlie-meader.com/api/visits?username=CharlieM312"
		);
		expect(warmVisits.headers.get("Cache-Control")).toContain("public");
		expect((await warmVisits.json())[0].destination_iata).toBe("HAM");

		const warmAirports = await SELF.fetch(
			"https://charlie-meader.com/api/visits/airports?username=CharlieM312&distinct=true"
		);
		expect((await warmAirports.json())[0].iata_code).toBe("HAM");

		const warmStats = await SELF.fetch(
			"https://charlie-meader.com/api/stats?username=CharlieM312"
		);
		expect((await warmStats.json()).total_distance_km).toBe(initialDistanceKm);

		// 2. PATCH /api/visits/:id changing only `iata_code` ("HAM" -> "FRA", omitting destination_iata)
		//    must sync destination_iata to "FRA", recalculate distance_km, and synchronously invalidate all 3 cached endpoints
		const patchRes = await SELF.fetch(
			`https://charlie-meader.com/api/visits/${createdVisit.id}`,
			{
				method: "PATCH",
				headers: {
					"Content-Type": "application/json",
					Authorization: `Bearer ${token}`,
				},
				body: JSON.stringify({ iata_code: "FRA" }),
			}
		);
		expect(patchRes.status).toBe(200);
		const patchBody = await patchRes.json();
		expect(patchBody.iata_code).toBe("FRA");
		expect(patchBody.destination_iata).toBe("FRA");
		expect(patchBody.distance_km).not.toBe(initialDistanceKm);

		// Immediate standard GET requests (even without no-cache) see FRA right away across all 3 endpoints
		const afterPatchVisits = await (
			await SELF.fetch("https://charlie-meader.com/api/visits?username=CharlieM312")
		).json();
		expect(afterPatchVisits[0].iata_code).toBe("FRA");
		expect(afterPatchVisits[0].destination_iata).toBe("FRA");

		const afterPatchAirports = await (
			await SELF.fetch(
				"https://charlie-meader.com/api/visits/airports?username=CharlieM312&distinct=true"
			)
		).json();
		expect(afterPatchAirports[0].iata_code).toBe("FRA");

		const afterPatchStats = await (
			await SELF.fetch("https://charlie-meader.com/api/stats?username=CharlieM312")
		).json();
		expect(afterPatchStats.total_distance_km).toBe(patchBody.distance_km);

		// 3. Mutate D1 directly out-of-band (simulating another colo / replica write while caches.default still holds FRA)
		//    and verify Cache-Control: no-cache, x-d1-bookmark, and ?_t=... all bypass caches.default and return no-store
		await env.DB.prepare(
			"UPDATE airport_visits SET notes = 'direct-d1-update' WHERE id = ?"
		)
			.bind(createdVisit.id)
			.run();

		// Standard cached GET still returns cached copy (notes === null)
		const cachedStill = await (
			await SELF.fetch("https://charlie-meader.com/api/visits?username=CharlieM312")
		).json();
		expect(cachedStill[0].notes).toBeNull();

		// Cache-Control: no-cache bypasses caches.default and does not overwrite public cache with no-store response
		const freshNoCacheRes = await SELF.fetch(
			"https://charlie-meader.com/api/visits?username=CharlieM312",
			{ headers: { "Cache-Control": "no-cache" } }
		);
		expect(freshNoCacheRes.headers.get("Cache-Control")).toBe("no-store");
		expect((await freshNoCacheRes.json())[0].notes).toBe("direct-d1-update");

		// x-d1-bookmark header also bypasses caches.default across /api/visits, /api/visits/airports, and /api/stats
		const freshBookmarkRes = await SELF.fetch(
			"https://charlie-meader.com/api/visits?username=CharlieM312",
			{ headers: { "x-d1-bookmark": "first-unconstrained" } }
		);
		expect(freshBookmarkRes.headers.get("Cache-Control")).toBe("no-store");
		expect((await freshBookmarkRes.json())[0].notes).toBe("direct-d1-update");

		const freshCacheBusterRes = await SELF.fetch(
			"https://charlie-meader.com/api/visits?username=CharlieM312&_t=1797972000000"
		);
		expect(freshCacheBusterRes.headers.get("Cache-Control")).toBe("no-store");
		expect((await freshCacheBusterRes.json())[0].notes).toBe("direct-d1-update");
	});

	it("hides visit dates across /api/visits, /api/visits/airports, and /api/stats for unauthenticated users while showing them to authenticated users without cache leaks", async () => {
		await env.DB.prepare("DELETE FROM airport_visits").run();
		await env.DB.prepare("DELETE FROM airports").run();
		await env.DB.prepare("DELETE FROM users").run();

		await env.DB.batch([
			env.DB.prepare(
				"INSERT INTO users (username, password, role, status) VALUES ('CharlieM312', 'DatePrivacyPass123!', 'admin', 'approved')"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('LHR', 'London Heathrow', 'London', 'UK', 51.47, -0.4543)"
			),
			env.DB.prepare(
				"INSERT INTO airports (iata_code, name, city, country, latitude, longitude) VALUES ('JFK', 'JFK International', 'New York', 'USA', 40.6413, -73.7781)"
			),
		]);

		const loginRes = await SELF.fetch("https://charlie-meader.com/api/login", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				"CF-Connecting-IP": "203.0.113.105",
			},
			body: JSON.stringify({ username: "CharlieM312", password: "DatePrivacyPass123!" }),
		});
		expect(loginRes.status).toBe(200);
		const { token } = await loginRes.json();

		await SELF.fetch("https://charlie-meader.com/api/visits", {
			method: "POST",
			headers: {
				"Content-Type": "application/json",
				Authorization: `Bearer ${token}`,
			},
			body: JSON.stringify({
				iata_code: "JFK",
				origin_iata: "LHR",
				visit_date: "2026-12-23",
				notes: "Holiday flight",
			}),
		});

		// 1. Authenticated GET requests first: return full dates with `private, no-store` and NEVER populate public edge cache
		const authVisitsRes = await SELF.fetch(
			"https://charlie-meader.com/api/visits?username=CharlieM312",
			{
				headers: {
					Authorization: `Bearer ${token}`,
					Origin: "https://charlie-meader.com",
				},
			}
		);
		expect(authVisitsRes.status).toBe(200);
		expect(authVisitsRes.headers.get("Cache-Control")).toBe("private, no-store");
		expect(authVisitsRes.headers.get("Access-Control-Allow-Origin")).toBe(
			"https://charlie-meader.com"
		);
		const authVisits = await authVisitsRes.json();
		expect(authVisits[0].visit_date).toBe("2026-12-23");

		const authAirportsRes = await SELF.fetch(
			"https://charlie-meader.com/api/visits/airports?username=CharlieM312&distinct=true",
			{ headers: { Authorization: `Bearer ${token}` } }
		);
		expect(authAirportsRes.headers.get("Cache-Control")).toBe("private, no-store");
		expect((await authAirportsRes.json())[0].last_visit_date).toBe("2026-12-23");

		const authStatsRes = await SELF.fetch(
			"https://charlie-meader.com/api/stats?username=CharlieM312",
			{ headers: { Authorization: `Bearer ${token}` } }
		);
		expect(authStatsRes.headers.get("Cache-Control")).toBe("private, no-store");
		const authStats = await authStatsRes.json();
		expect(authStats.first_visit_date).toBe("2026-12-23");
		expect(authStats.last_visit_date).toBe("2026-12-23");
		expect(authStats.visits_by_year).toEqual([
			{ year: "2026", visit_count: 1, unique_airports: 1 },
		]);

		// 2. Subsequent unauthenticated GET requests receive null/empty dates (and Vary: Authorization)
		const publicVisitsRes = await SELF.fetch(
			"https://charlie-meader.com/api/visits?username=CharlieM312"
		);
		expect(publicVisitsRes.status).toBe(200);
		expect(publicVisitsRes.headers.get("Vary")).toContain("Authorization");
		const publicVisits = await publicVisitsRes.json();
		expect(publicVisits.length).toBe(1);
		expect(publicVisits[0].iata_code).toBe("JFK");
		expect(publicVisits[0].visit_date).toBeNull();

		const publicAirportsRes = await SELF.fetch(
			"https://charlie-meader.com/api/visits/airports?username=CharlieM312&distinct=true"
		);
		const publicAirports = await publicAirportsRes.json();
		expect(publicAirports[0].iata_code).toBe("JFK");
		expect(publicAirports[0].visit_count).toBe(1);
		expect(publicAirports[0].last_visit_date).toBeNull();

		const publicStatsRes = await SELF.fetch(
			"https://charlie-meader.com/api/stats?username=CharlieM312"
		);
		const publicStats = await publicStatsRes.json();
		expect(publicStats.total_visits).toBe(1);
		expect(publicStats.unique_airports).toBe(1);
		expect(publicStats.first_visit_date).toBeNull();
		expect(publicStats.last_visit_date).toBeNull();
		expect(publicStats.visits_by_year).toEqual([]);
	});
});
